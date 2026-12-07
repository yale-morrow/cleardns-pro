"""Consistent SQLite backup while the service is running (run on VPS)."""
import argparse
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

parser=argparse.ArgumentParser()
parser.add_argument('--source',default='data/cleardns.sqlite3')
parser.add_argument('--destination',default='')
args=parser.parse_args()
source=Path(args.source)
if not source.exists():
    parser.error('Database not found. Did you run setup?')
name=args.destination or f'cleardns-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.backup'
with sqlite3.connect(source) as live, sqlite3.connect(name) as target:
    live.backup(target)
print('Backed up SQLite database to',name)
print('Also back up .env and any device profile, securely and separately.')
