"""Hosts/domain blocklists, label-safe suffix matching, and rule precedence."""
from __future__ import annotations
import ipaddress
import re
from pathlib import Path

LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip('.')
    try:
        value = value.encode('idna').decode('ascii')
    except UnicodeError as exc:
        raise ValueError('Invalid internationalized domain') from exc
    if len(value) > 253 or len(value) < 3 or '.' not in value:
        raise ValueError('Expected a fully qualified domain')
    if not all(LABEL.fullmatch(label) for label in value.split('.')):
        raise ValueError('Invalid DNS domain')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError('IP addresses are not domain rules')


def parse_domains(content: str) -> set[str]:
    """Accept hosts-file lines and exact domains. Never parse ABP syntax as domain names."""
    domains = set()
    for raw in content.splitlines():
        line = raw.partition('#')[0].strip()
        if not line:
            continue
        columns = line.split()
        if len(columns) > 1:
            if columns[0] not in {'0.0.0.0', '127.0.0.1', '::', '::1'}:
                continue
            candidates = columns[1:]
        else:
            candidates = columns
        for candidate in candidates:
            try:
                domain = normalize_domain(candidate)
            except ValueError:
                continue
            if domain not in {'localhost.localdomain', 'local.domain'}:
                domains.add(domain)
    return domains


def matches(domain: str, entries: set[str]) -> bool:
    """example.com matches itself and a.example.com, not notexample.com."""
    value = normalize_domain(domain)
    labels = value.split('.')
    return any('.'.join(labels[i:]) in entries for i in range(len(labels) - 1))


def classify(domain: str, blocklist: set[str], allowed: set[str], denied: set[str], enabled=True) -> str:
    if not enabled:
        return 'allowed'
    if matches(domain, allowed):
        return 'allowed'  # explicit allow beats user deny and public lists
    if matches(domain, denied) or matches(domain, blocklist):
        return 'blocked'
    return 'allowed'


def read_cached(path: Path) -> set[str]:
    try:
        return parse_domains(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return set()
