"""ClearDNS private RFC 8484 DNS-over-HTTPS service and management API.

Threat model: one trusted person controlling the HTTPS reverse proxy. Each device
gets its own high-entropy URL token. Admin API uses a separate bearer token.
Run behind TLS, never publish the FastAPI HTTP port directly.
"""
from __future__ import annotations
import asyncio
import base64
import binascii
import hmac
import os
import time
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import dns.flags
import dns.message
import dns.rdatatype
import dns.rcode
import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from cleardns.profiles import declaration, ios27_profile, legacy_profile
from cleardns.rules import classify, parse_domains, read_cached, normalize_domain
from cleardns.storage import Store

BASE = Path(__file__).resolve().parent
MAX_WIRE = 4096
MAX_UPSTREAM_REPLY = 65535
DEFAULT_LISTS = ('https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts,'
                 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/light-onlydomains.txt')
DEFAULT_UPSTREAMS = 'https://cloudflare-dns.com/dns-query,https://dns.quad9.net/dns-query'


@dataclass
class Runtime:
    store: Store
    client: httpx.AsyncClient
    data_dir: Path
    admin_token: str
    domain: str
    blocklists: list[str]
    upstreams: list[str]
    blocked_domains: set[str] = field(default_factory=set)
    refreshed_at: int | None = None
    refresh_error: str | None = None
    refresh_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    limits: dict[int, deque] = field(default_factory=dict)

    def take_quota(self, client_id: int):
        now = time.monotonic()
        q = self.limits.setdefault(client_id, deque())
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= 1200:  # personal device limit; prevents a leaked token becoming an open resolver
            return False
        q.append(now)
        return True

    async def refresh(self):
        async with self.refresh_lock:
            candidate: set[str] = set()
            problems = []
            for url in self.blocklists:
                try:
                    r = await self.client.get(url, timeout=35, follow_redirects=True)
                    r.raise_for_status()
                    if len(r.content) > 20_000_000:
                        raise ValueError('Blocklist exceeded size limit')
                    entries = parse_domains(r.text)
                    if len(entries) < 1000:
                        raise ValueError('Refusing unexpectedly small blocklist')
                    candidate.update(entries)
                except Exception as e:
                    problems.append(type(e).__name__)
            if problems and self.blocked_domains:
                self.refresh_error = 'Keeping last complete list; source failures: ' + ', '.join(problems)
                return
            if not candidate:
                self.refresh_error = 'No usable blocklist available: ' + ', '.join(problems)
                return
            tmp = self.data_dir / 'blocklist.pending'
            tmp.write_text('\n'.join(sorted(candidate)) + '\n', encoding='utf-8')
            tmp.replace(self.data_dir / 'blocklist.txt')
            self.blocked_domains = candidate
            self.refreshed_at = int(time.time())
            self.refresh_error = ', '.join(problems) if problems else None


async def maintain(runtime: Runtime):
    while True:
        await asyncio.sleep(12 * 3600)
        await runtime.refresh()
        runtime.store.cleanup(hours=24)


@asynccontextmanager
async def lifespan(app: FastAPI):
    admin = os.getenv('ADMIN_TOKEN', '')
    if len(admin) < 32:
        raise RuntimeError('Missing strong ADMIN_TOKEN: run python tools/setup.py')
    data_dir = Path(os.getenv('DATA_DIR', 'data')).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(data_dir / 'cleardns.sqlite3')
    upstreams = [u.strip() for u in os.getenv('UPSTREAM_DOH_URLS', DEFAULT_UPSTREAMS).split(',') if u.strip()]
    lists = [u.strip() for u in os.getenv('BLOCKLIST_URLS', DEFAULT_LISTS).split(',') if u.strip()]
    if not upstreams or not lists or any(not u.startswith('https://') for u in upstreams + lists):
        raise RuntimeError('Blocklists and upstream resolvers must be HTTPS URLs')
    limits = httpx.Limits(max_connections=50, max_keepalive_connections=15)
    async with httpx.AsyncClient(timeout=10, limits=limits) as client:
        runtime = Runtime(store=store, client=client, data_dir=data_dir,
                          admin_token=admin, domain=os.getenv('DNS_DOMAIN', 'localhost'),
                          blocklists=lists, upstreams=upstreams,
                          blocked_domains=read_cached(data_dir / 'blocklist.txt'))
        app.state.runtime = runtime
        await runtime.refresh()
        store.cleanup(hours=24)
        task = asyncio.create_task(maintain(runtime))
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


app = FastAPI(title='ClearDNS Pro', lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


def state(request: Request) -> Runtime:
    return request.app.state.runtime


def admin_auth(request: Request) -> Runtime:
    rt = state(request)
    auth = request.headers.get('authorization', '')
    if not auth.startswith('Bearer ') or not hmac.compare_digest(auth[7:].encode(), rt.admin_token.encode()):
        raise HTTPException(status_code=401, detail='Invalid admin credentials',
                            headers={'WWW-Authenticate': 'Bearer'})
    return rt


@app.middleware('http')
async def default_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Frame-Options'] = 'DENY'
    private = request.url.path.startswith(('/api/', '/dns-query/'))
    response.headers['Cache-Control'] = 'no-store' if private else 'no-cache'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    return response


@app.get('/')
async def index():
    return FileResponse(BASE / 'static' / 'index.html', media_type='text/html')


@app.get('/app.css')
async def css():
    return FileResponse(BASE / 'static' / 'app.css', media_type='text/css')


@app.get('/app.js')
async def js():
    return FileResponse(BASE / 'static' / 'app.js', media_type='application/javascript')


@app.get('/healthz')
async def health():
    return {'status': 'online'}  # intentionally does not disclose users, browsing, tokens


@app.get('/api/status')
async def api_status(rt: Runtime = Depends(admin_auth)):
    return {'settings': {'enabled': rt.store.get_setting('enabled'),
                         'query_logs': rt.store.get_setting('query_logs')},
            'filter': {'domains': len(rt.blocked_domains), 'refreshed_at': rt.refreshed_at,
                       'error': rt.refresh_error, 'sources': len(rt.blocklists)},
            'stats': rt.store.stats(), 'devices': rt.store.clients(),
            'domain': rt.domain}


class SettingsUpdate(BaseModel):
    enabled: bool | None = None
    query_logs: bool | None = None


@app.patch('/api/settings')
async def settings_update(body: SettingsUpdate, rt: Runtime = Depends(admin_auth)):
    updates = body.model_dump(exclude_none=True)
    if not updates:
        raise HTTPException(400, 'No settings supplied')
    rt.store.update_settings(updates)
    if updates.get('query_logs') is False:
        rt.store.clear_history()  # disable + destroy previously captured domain history
    return {'ok': True}


@app.post('/api/refresh')
async def refresh(rt: Runtime = Depends(admin_auth)):
    await rt.refresh()
    return {'domains': len(rt.blocked_domains), 'error': rt.refresh_error}


@app.get('/api/rules')
async def rules(rt: Runtime = Depends(admin_auth)):
    return rt.store.rules()


class RuleChange(BaseModel):
    kind: str
    domain: str


@app.post('/api/rules')
async def add_rule(body: RuleChange, rt: Runtime = Depends(admin_auth)):
    try:
        domain = rt.store.add_rule(body.kind, body.domain)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None
    return {'ok': True, 'domain': domain}


@app.delete('/api/rules')
async def remove_rule(body: RuleChange, rt: Runtime = Depends(admin_auth)):
    try:
        result = rt.store.remove_rule(body.kind, body.domain)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None
    return {'deleted': result}


@app.get('/api/history')
async def history(rt: Runtime = Depends(admin_auth)):
    return {'logs_enabled': rt.store.get_setting('query_logs'), 'rows': rt.store.history()}


class ClientNew(BaseModel):
    name: str = Field(min_length=1, max_length=40)


@app.post('/api/clients')
async def create_client(body: ClientNew, rt: Runtime = Depends(admin_auth)):
    client = rt.store.create_client(body.name)
    url = f'https://{rt.domain}/dns-query/{client["token"]}'
    profile = legacy_profile(url).decode('utf-8')
    return {'id': client['id'], 'name': client['name'], 'doh_url': url,
            'profile_xml': profile, 'profile_ios27_xml': ios27_profile(url).decode('utf-8'),
            'declaration_json': declaration(url).decode('utf-8'),
            'notice': 'Device URL is only returned once; do not share it.'}


@app.delete('/api/clients/{client_id}')
async def revoke(client_id: int, rt: Runtime = Depends(admin_auth)):
    rt.limits.pop(client_id, None)
    return {'deleted': rt.store.revoke_client(client_id)}


@app.get('/api/check')
async def check(domain: str, rt: Runtime = Depends(admin_auth)):
    try:
        canonical = normalize_domain(domain)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    r = rt.store.rules()
    result = classify(canonical, rt.blocked_domains, set(r['allow']), set(r['deny']),
                      enabled=rt.store.get_setting('enabled'))
    return {'domain': canonical, 'result': result}


async def decode_wire(request: Request):
    if request.method == 'POST':
        if request.headers.get('content-type', '').partition(';')[0].strip().lower() != 'application/dns-message':
            raise HTTPException(status_code=415, detail='Use application/dns-message')
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_WIRE:
                raise HTTPException(413, 'Invalid DNS query size')
            body.extend(chunk)
        wire = bytes(body)
    else:
        encoded = request.query_params.get('dns', '')
        if len(encoded) > 6000:
            raise HTTPException(413, 'DNS URL too long')
        try:
            wire = base64.b64decode(encoded + '=' * (-len(encoded) % 4), altchars=b'-_', validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(status_code=400, detail='Invalid base64url DNS query') from None
    if not wire or len(wire) > MAX_WIRE:
        raise HTTPException(status_code=413, detail='Invalid DNS query size')
    try:
        msg = dns.message.from_wire(wire)
    except Exception:
        raise HTTPException(status_code=400, detail='Malformed DNS wire format') from None
    if len(msg.question) != 1 or msg.flags & dns.flags.QR or msg.opcode() != 0:
        raise HTTPException(status_code=400, detail='Expected one standard DNS question')
    return wire, msg


def dns_error(query, rc):
    reply = dns.message.make_response(query)
    reply.flags |= dns.flags.RA
    reply.set_rcode(rc)
    return Response(content=reply.to_wire(), media_type='application/dns-message')


def valid_upstream(query, reply):
    if reply.id != query.id or not (reply.flags & dns.flags.QR) or len(reply.question) != 1:
        return False
    question = reply.question[0]
    expected = query.question[0]
    return (question.name == expected.name and question.rdtype == expected.rdtype and
            question.rdclass == expected.rdclass)


@app.api_route('/dns-query/{token}', methods=['GET', 'POST'])
async def doh(request: Request, token: str):
    rt = state(request)
    device = rt.store.authenticate_client(token)
    if not device:
        raise HTTPException(status_code=404)  # hide existence of device routes
    if not rt.take_quota(device['id']):
        raise HTTPException(status_code=429, detail='Personal DNS query rate limit reached')
    wire, query = await decode_wire(request)
    qname = query.question[0].name.to_text(omit_final_dot=True).lower()
    rules = rt.store.rules()
    enabled = rt.store.get_setting('enabled')
    try:
        decision = classify(qname, rt.blocked_domains, set(rules['allow']), set(rules['deny']), enabled)
    except ValueError:
        decision = 'allowed'  # forward SRV and other legal-but-special DNS names
    if decision == 'blocked':
        rt.store.record(device['id'], qname, 'blocked')
        return dns_error(query, dns.rcode.NXDOMAIN)

    for endpoint in rt.upstreams:
        try:
            response = await rt.client.post(endpoint, content=wire,
                                            headers={'Content-Type': 'application/dns-message',
                                                     'Accept': 'application/dns-message'}, timeout=8)
            response.raise_for_status()
            if len(response.content) > MAX_UPSTREAM_REPLY:
                raise ValueError('Oversized upstream answer')
            answer = dns.message.from_wire(response.content)
            if not valid_upstream(query, answer):
                raise ValueError('Unexpected upstream DNS response')
            # Also block ad/tracker names reached through CNAME aliases.
            cname_targets = [r.target.to_text(omit_final_dot=True).lower()
                             for rrset in answer.answer if rrset.rdtype == dns.rdatatype.CNAME
                             for r in rrset]
            for target in cname_targets:
                try:
                    if classify(target, rt.blocked_domains, set(rules['allow']),
                                set(rules['deny']), enabled) == 'blocked':
                        rt.store.record(device['id'], qname, 'blocked')
                        return dns_error(query, dns.rcode.NXDOMAIN)
                except ValueError:
                    pass
            rt.store.record(device['id'], qname, 'allowed')
            return Response(content=response.content, media_type='application/dns-message')
        except (httpx.HTTPError, ValueError, dns.exception.DNSException):
            continue
    rt.store.record(device['id'], qname, 'failed')
    return dns_error(query, dns.rcode.SERVFAIL)
