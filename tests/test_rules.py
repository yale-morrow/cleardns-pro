from cleardns.rules import classify, matches, normalize_domain, parse_domains
import pytest


def test_hosts_and_plain_domain_parser():
    rows = ('0.0.0.0 ads.example.com tracking.example.com # comment\n'
            '127.0.0.1 pictures.test\n||bad-adblock-syntax^\n'
            'direct.test\n0.0.0.0 localhost\n')
    assert parse_domains(rows) == {'ads.example.com','tracking.example.com','pictures.test','direct.test'}


def test_subdomain_matching_without_suffix_confusion():
    entries = {'ads.example.com'}
    assert matches('ADS.EXAMPLE.COM.', entries)
    assert matches('one.two.ads.example.com', entries)
    assert not matches('notads.example.com', entries)
    assert not matches('example.com', entries)


def test_allowlist_overrides_everything():
    assert classify('sub.example.com', {'example.com'}, {'sub.example.com'}, {'example.com'}) == 'allowed'
    assert classify('example.com', {'example.com'}, set(), set()) == 'blocked'
    assert classify('example.com', {'example.com'}, set(), set(), enabled=False) == 'allowed'


def test_validation():
    with pytest.raises(ValueError): normalize_domain('https://bad.example.com/ads')
    with pytest.raises(ValueError): normalize_domain('bad..example.com')
    assert normalize_domain('EXAMPLE.COM.') == 'example.com'
    assert normalize_domain('bücher.de') == 'xn--bcher-kva.de'
