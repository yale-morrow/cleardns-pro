import json
import plistlib
import pytest
from cleardns.profiles import declaration, ios27_profile, legacy_profile, validate_doh_url
from tools.check import profile_url


@pytest.mark.parametrize('profile', [legacy_profile, ios27_profile])
def test_probe_accepts_both_profile_formats(tmp_path, profile):
    url = 'https://dns.example.com/dns-query/' + 'z' * 48
    path = tmp_path / 'test.mobileconfig'
    path.write_bytes(profile(url))
    assert profile_url(path) == url


def test_ios27_profile_contains_linked_activation():
    url = 'https://dns.example.com/dns-query/' + 'z' * 48
    profile = plistlib.loads(ios27_profile(url))
    assert profile['PayloadRemovalDisallowed'] is False
    payload, = profile['PayloadContent']
    assert payload['PayloadType'] == 'com.apple.declarations'
    activation, configuration = map(json.loads, payload['Declarations'])
    assert activation['Type'] == 'com.apple.activation.simple'
    assert configuration['Type'] == 'com.apple.configuration.network.dns-settings'
    assert activation['Payload']['StandardConfigurations'] == [configuration['Identifier']]
    assert configuration['Payload']['DNSSettings'] == {
        'DNSProtocol': 'HTTPS', 'ServerURL': url, 'AllowFailover': False,
    }


def test_legacy_profile_is_valid_plist_and_removable():
    url='https://dns.example.com/dns-query/secret'
    data=plistlib.loads(legacy_profile(url))
    assert data['PayloadRemovalDisallowed'] is False
    settings=data['PayloadContent'][0]['DNSSettings']
    assert settings['DNSProtocol']=='HTTPS'
    assert settings['ServerURL']==url
    assert not settings['AllowFailover']


def test_declarative_schema_example():
    url='https://dns.example.com/dns-query/secret'
    data=json.loads(declaration(url))
    assert data['Type']=='com.apple.configuration.network.dns-settings'
    assert data['Payload']['DNSSettings']['ServerURL']==url


def test_no_plaintext_or_other_servers():
    for u in ['http://dns.example.com/dns-query/x','https://evil.example.com',
              'https://dns.example.com/dns-query/x?leak=1','https://user:pass@dns.example.com/dns-query/x']:
        with pytest.raises(ValueError): validate_doh_url(u)
