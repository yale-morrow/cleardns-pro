"""Probe ClearDNS without putting the private DNS URL in shell history or output."""
from __future__ import annotations

import argparse
import base64
import json
import plistlib
import sys
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import dns.message
import dns.rcode
import httpx


def profile_url(profile: Path) -> str:
    contents = plistlib.loads(profile.read_bytes())
    for payload in contents['PayloadContent']:
        if payload['PayloadType'] == 'com.apple.dnsSettings.managed':
            return payload['DNSSettings']['ServerURL']
        if payload['PayloadType'] == 'com.apple.declarations':
            for entry in payload['Declarations']:
                declaration = json.loads(entry)
                if declaration['Type'] == 'com.apple.configuration.network.dns-settings':
                    return declaration['Payload']['DNSSettings']['ServerURL']
    raise ValueError('Profile has no encrypted DNS payload')


def query(client: httpx.Client, url: str, domain: str, method: str):
    request = dns.message.make_query(domain, 'A', id=0)
    wire = request.to_wire()
    headers = {'Accept': 'application/dns-message'}
    if method == 'GET':
        encoded = base64.urlsafe_b64encode(wire).decode().rstrip('=')
        response = client.get(url, params={'dns': encoded}, headers=headers)
    else:
        headers['Content-Type'] = 'application/dns-message'
        response = client.post(url, content=wire, headers=headers)
    response.raise_for_status()
    if response.headers.get('content-type', '').split(';', 1)[0] != 'application/dns-message':
        raise ValueError('Unexpected HTTP response type')
    answer = dns.message.from_wire(response.content)
    if not request.is_response(answer):
        raise ValueError('DNS response does not match the query')
    print(f'{method} {domain}: {dns.rcode.to_text(answer.rcode())}')
    return answer


def verify_deployment(client: httpx.Client, url: str) -> bool:
    parts = urlsplit(url)
    origin = urlunsplit((parts.scheme, parts.netloc, '', '', ''))
    failed = False
    expected_http = {
        '/healthz': 200,
        '/': 404,
        '/api/status': 404,
        '/dns-query/' + '0' * 48: 404,
    }
    for path, expected in expected_http.items():
        status = client.get(origin + path).status_code
        label = 'unrecognized device' if path.startswith('/dns-query/') else path
        print(f'GET {label}: HTTP {status} (expected {expected})')
        failed |= status != expected
    for method in ('GET', 'POST'):
        blocked = query(client, url, 'doubleclick.net', method)
        allowed = query(client, url, 'example.com', method)
        failed |= blocked.rcode() != dns.rcode.NXDOMAIN
        failed |= allowed.rcode() != dns.rcode.NOERROR or not allowed.answer
    return not failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--profile', type=Path, help='Path to a private .mobileconfig')
    source.add_argument('--url', help='Legacy input. Prefer --profile to keep credentials out of shell history.')
    parser.add_argument('--domain', default='doubleclick.net')
    parser.add_argument('--method', choices=('GET', 'POST'), default='POST')
    parser.add_argument('--local', action='store_true', help='Use the profile token with the local Windows server')
    parser.add_argument('--verify-deployment', action='store_true', help='Verify TLS, routes and both DoH methods')
    args = parser.parse_args()
    if args.verify_deployment and (args.local or not args.profile):
        parser.error('Deployment verification requires a production profile and HTTPS')
    try:
        url = profile_url(args.profile) if args.profile else args.url
        parts = urlsplit(url)
        if (parts.username or parts.password or parts.query or parts.fragment or not parts.hostname
                or not parts.path.startswith('/dns-query/')):
            raise ValueError('Invalid DNS URL')
        if args.local:
            url = 'http://127.0.0.1:8053' + parts.path
        elif parts.scheme != 'https' and not (parts.scheme == 'http' and parts.hostname == '127.0.0.1'):
            raise ValueError('Remote DNS requires HTTPS')
        if args.verify_deployment and parts.scheme != 'https':
            raise ValueError('Deployment verification requires HTTPS')

        with httpx.Client(timeout=20, follow_redirects=False, trust_env=False) as client:
            if args.verify_deployment:
                return 0 if verify_deployment(client, url) else 1
            answer = query(client, url, args.domain, args.method)
            print('Answers:', ', '.join(record.to_text() for record in answer.answer) or '(none)')
            return 0
    except httpx.HTTPStatusError as error:
        print(f'Probe failed: HTTP {error.response.status_code}', file=sys.stderr)
    except Exception as error:
        # Some exceptions include the full request URL. Only print the type.
        print(f'Probe failed: {type(error).__name__}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
