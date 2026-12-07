"""iOS DNS configuration artifacts. Legacy profile is deprecated on iOS 27+."""
from __future__ import annotations
import json
import plistlib
import uuid
from urllib.parse import urlsplit


def validate_doh_url(url: str) -> str:
    parts = urlsplit(url)
    if (parts.scheme != 'https' or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment or not parts.path.startswith('/dns-query/')):
        raise ValueError('DoH URL must be HTTPS with a private /dns-query/ token path')
    return url


def _profile(title: str, payload_type: str, settings: dict) -> bytes:
    payload = {
        'PayloadType': 'Configuration', 'PayloadVersion': 1,
        'PayloadIdentifier': 'dev.cleardns.profile.' + str(uuid.uuid4()),
        'PayloadUUID': str(uuid.uuid4()).upper(),
        'PayloadDisplayName': title, 'PayloadDescription': 'Encrypted DNS filtering for this device',
        'PayloadOrganization': 'Personal ClearDNS deployment',
        'PayloadRemovalDisallowed': False,
        'PayloadContent': [{
            'PayloadType': payload_type,
            'PayloadVersion': 1, 'PayloadIdentifier': 'dev.cleardns.settings.' + str(uuid.uuid4()),
            'PayloadUUID': str(uuid.uuid4()).upper(), 'PayloadDisplayName': title,
            **settings,
        }],
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML)


def legacy_profile(doh_url: str, title='ClearDNS Private DNS') -> bytes:
    """Classic manually-installable .mobileconfig, deprecated starting iOS 27."""
    validate_doh_url(doh_url)
    return _profile(title, 'com.apple.dnsSettings.managed', {
        'DNSSettings': {'DNSProtocol': 'HTTPS', 'ServerURL': doh_url, 'AllowFailover': False},
    })


def declaration(doh_url: str, title='ClearDNS Private DNS') -> bytes:
    """iOS 27 declarative management declaration; requires a supported installation path."""
    validate_doh_url(doh_url)
    data = {'Type': 'com.apple.configuration.network.dns-settings',
            'Identifier': str(uuid.uuid4()).upper(), 'ServerToken': str(uuid.uuid4()).upper(),
            'Payload': {'VisibleName': title, 'DNSSettings': {
                'DNSProtocol': 'HTTPS', 'ServerURL': doh_url, 'AllowFailover': False}}}
    return (json.dumps(data, indent=2) + '\n').encode()


def ios27_profile(doh_url: str, title='ClearDNS Private DNS') -> bytes:
    """Locally installable declarations profile for iOS 27 and later."""
    configuration = declaration(doh_url, title)
    activation = {
        'Type': 'com.apple.activation.simple',
        'Identifier': str(uuid.uuid4()).upper(),
        'ServerToken': str(uuid.uuid4()).upper(),
        'Payload': {'StandardConfigurations': [json.loads(configuration)['Identifier']]},
    }
    return _profile(title, 'com.apple.declarations', {
        'Declarations': [json.dumps(activation).encode('utf-8'), configuration],
    })
