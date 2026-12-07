"""SQLite persistence: hashed per-device tokens; no domain history by default."""
from __future__ import annotations
import hashlib
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path


def token_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode('utf-8')).hexdigest()


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA busy_timeout=8000')
        return db

    @contextmanager
    def _transaction(self):
        with closing(self.connect()) as db, db:
            yield db

    def init(self):
        with self._transaction() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
              CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, last_seen INTEGER);
              CREATE TABLE IF NOT EXISTS rules (
                kind TEXT NOT NULL CHECK(kind IN ('allow','deny')),
                domain TEXT NOT NULL, PRIMARY KEY(kind, domain));
              CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY, value TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS daily_stats (
                day TEXT NOT NULL, client_id INTEGER NOT NULL,
                allowed INTEGER NOT NULL DEFAULT 0,
                blocked INTEGER NOT NULL DEFAULT 0,
                failed INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(day, client_id));
              CREATE TABLE IF NOT EXISTS query_history (
                id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL,
                client_id INTEGER NOT NULL, domain TEXT NOT NULL,
                action TEXT NOT NULL);
              CREATE INDEX IF NOT EXISTS idx_history_ts ON query_history(timestamp DESC);
            ''')
            db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES ('enabled','true'),('query_logs','false')")

    def create_client(self, name: str, secret: str | None = None):
        if not isinstance(name, str) or not (1 <= len(name.strip()) <= 40):
            raise ValueError('Client name must be between 1 and 40 characters')
        token = secret or secrets.token_urlsafe(36)
        if len(token) < 32:
            raise ValueError('DNS device token too short')
        now = int(time.time())
        with self._transaction() as db:
            cursor = db.execute('INSERT INTO clients(name,hash,created_at) VALUES (?,?,?)',
                                (name.strip(), token_hash(token), now))
            client_id = cursor.lastrowid
        return {'id': client_id, 'name': name.strip(), 'token': token}

    def authenticate_client(self, secret: str):
        if not secret or len(secret) > 256:
            return None
        with self._transaction() as db:
            row = db.execute('SELECT id,name FROM clients WHERE hash=?', (token_hash(secret),)).fetchone()
        return dict(row) if row else None

    def clients(self):
        with self._transaction() as db:
            return [dict(row) for row in db.execute(
                'SELECT id,name,created_at,last_seen FROM clients ORDER BY id DESC')]

    def revoke_client(self, client_id: int):
        with self._transaction() as db:
            deleted = db.execute('DELETE FROM clients WHERE id=?', (client_id,)).rowcount
        return bool(deleted)

    def get_setting(self, key):
        with self._transaction() as db:
            row = db.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
        return row['value'] == 'true' if row else False

    def update_settings(self, changed: dict[str, bool]):
        with self._transaction() as db:
            for key, value in changed.items():
                if key not in {'enabled', 'query_logs'} or not isinstance(value, bool):
                    raise ValueError('Invalid setting')
                db.execute('INSERT INTO settings(key,value) VALUES(?,?) '
                           'ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                           (key, 'true' if value else 'false'))

    def rules(self):
        with self._transaction() as db:
            rows = db.execute('SELECT kind,domain FROM rules ORDER BY kind,domain').fetchall()
        return {'allow': [r['domain'] for r in rows if r['kind'] == 'allow'],
                'deny': [r['domain'] for r in rows if r['kind'] == 'deny']}

    def add_rule(self, kind, domain):
        if kind not in {'allow', 'deny'}:
            raise ValueError('Invalid rule kind')
        from cleardns.rules import normalize_domain
        domain = normalize_domain(domain)
        with self._transaction() as db:
            db.execute('INSERT OR IGNORE INTO rules(kind,domain) VALUES (?,?)', (kind, domain))
        return domain

    def remove_rule(self, kind, domain):
        if kind not in {'allow', 'deny'}:
            raise ValueError('Invalid rule kind')
        from cleardns.rules import normalize_domain
        domain = normalize_domain(domain)
        with self._transaction() as db:
            count = db.execute('DELETE FROM rules WHERE kind=? AND domain=?', (kind, domain)).rowcount
        return bool(count)

    def record(self, client_id, domain, action):
        if action not in {'allowed', 'blocked', 'failed'}:
            return
        now = int(time.time())
        day = datetime.fromtimestamp(now, tz=timezone.utc).strftime('%Y-%m-%d')
        with self._transaction() as db:
            db.execute(f'''INSERT INTO daily_stats(day,client_id,{action}) VALUES(?,?,1)
                      ON CONFLICT(day,client_id) DO UPDATE SET {action}={action}+1''', (day, client_id))
            db.execute('UPDATE clients SET last_seen=? WHERE id=?', (now, client_id))
            if self.get_setting_inside(db, 'query_logs'):
                db.execute('INSERT INTO query_history(timestamp,client_id,domain,action) VALUES(?,?,?,?)',
                           (now, client_id, domain, action))

    @staticmethod
    def get_setting_inside(db, key):
        row = db.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
        return bool(row and row['value'] == 'true')

    def stats(self):
        with self._transaction() as db:
            row = db.execute('SELECT COALESCE(SUM(allowed),0) allowed, '
                             'COALESCE(SUM(blocked),0) blocked, COALESCE(SUM(failed),0) failed '
                             'FROM daily_stats').fetchone()
            days = [dict(r) for r in db.execute('''
                SELECT day,SUM(allowed) allowed,SUM(blocked) blocked,SUM(failed) failed
                FROM daily_stats WHERE day>=date('now','-13 days')
                GROUP BY day ORDER BY day ASC''')]
            clients = [dict(r) for r in db.execute('''
                SELECT c.id,c.name,COALESCE(SUM(s.allowed),0) allowed,
                COALESCE(SUM(s.blocked),0) blocked,COALESCE(SUM(s.failed),0) failed
                FROM clients c LEFT JOIN daily_stats s ON s.client_id=c.id
                GROUP BY c.id ORDER BY blocked DESC''')]
            top = [dict(r) for r in db.execute('''
                SELECT domain,COUNT(*) AS hits FROM query_history
                WHERE action='blocked' AND timestamp >= strftime('%s','now')-86400 GROUP BY domain ORDER BY hits DESC LIMIT 10''')]
        return {'totals': dict(row), 'days': days, 'clients': clients, 'top_blocked': top}

    def history(self, limit=75):
        limit = max(1, min(int(limit), 150))
        with self._transaction() as db:
            rows = db.execute('''SELECT h.timestamp,COALESCE(c.name,'Revoked device') client,
                            h.domain,h.action FROM query_history h LEFT JOIN clients c ON c.id=h.client_id
                            WHERE h.timestamp >= strftime('%s','now')-86400 ORDER BY h.id DESC LIMIT ?''', (limit,)).fetchall()
        return [dict(r) for r in rows]

    def cleanup(self, hours=24):
        with self._transaction() as db:
            db.execute('DELETE FROM query_history WHERE timestamp < ?',
                       (int(time.time()) - int(hours) * 3600,))
            db.execute("DELETE FROM daily_stats WHERE day < date('now','-365 days')")

    def clear_history(self):
        with self._transaction() as db:
            db.execute('DELETE FROM query_history')
