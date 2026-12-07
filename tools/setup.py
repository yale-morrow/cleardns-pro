"""First-time setup: generate admin secret, iPhone secret, .env and profiles.

Run this from the repository root on Windows, Linux, or macOS.
"""
from __future__ import annotations
import argparse
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cleardns.profiles import declaration, ios27_profile, legacy_profile
from cleardns.rules import normalize_domain
from cleardns.storage import Store

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description='Prepare a private ClearDNS deployment.')
    parser.add_argument('--domain', required=True, help='Public DNS hostname, e.g. dns.example.com')
    args = parser.parse_args()
    try:
        domain = normalize_domain(args.domain)
    except ValueError:
        parser.error('Provide a valid DNS hostname without https:// or a path')
    env_file = ROOT / '.env'
    if env_file.exists():
        parser.error('.env already exists. Back it up before running setup again; existing secrets were NOT overwritten.')
    root_data = ROOT / 'data'
    root_secret = ROOT / 'secrets'
    root_data.mkdir(exist_ok=True)
    root_secret.mkdir(exist_ok=True)
    admin_token = secrets.token_urlsafe(42)
    content = f'DNS_DOMAIN={domain}\nADMIN_TOKEN={admin_token}\n'
    env_file.write_text(content, encoding='utf-8')
    if os.name != 'nt':
        env_file.chmod(0o600)
    store = Store(root_data / 'cleardns.sqlite3')
    device = store.create_client('My iPhone')
    url = f'https://{domain}/dns-query/{device["token"]}'
    legacy_file = root_secret / 'ClearDNS-iPhone.mobileconfig'
    legacy_file.write_bytes(legacy_profile(url))
    ios27_file = root_secret / 'ClearDNS-iOS27.mobileconfig'
    ios27_file.write_bytes(ios27_profile(url))
    decl_file = root_secret / 'ClearDNS-iOS27-declaration.json'
    decl_file.write_bytes(declaration(url))
    admin_file = root_secret / 'admin-access-token.txt'
    admin_file.write_text(admin_token+'\n', encoding='utf-8')
    if os.name != 'nt':
        for f in (legacy_file, ios27_file, decl_file, admin_file):
            f.chmod(0o600)
    print('ClearDNS setup created:')
    print('  .env                         (private; never commit to GitHub)')
    print('  data/cleardns.sqlite3        (private; backup securely)')
    print('  secrets/admin-access-token.txt (dashboard access)')
    print('  secrets/ClearDNS-iPhone.mobileconfig (classic iOS profile; deprecated on iOS 27)')
    print('  secrets/ClearDNS-iOS27.mobileconfig (local installation for iOS 27+)')
    print('  secrets/ClearDNS-iOS27-declaration.json (requires supported installation workflow)')
    print('\nNext: run local tests, then configure DNS and deploy to a VPS.')
    print('DO NOT install the iPhone profile until your public HTTPS endpoint is working.')


if __name__ == '__main__':
    main()
