from __future__ import annotations

import ipaddress
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from open_webui.utils.proxy_headers import DirectPeerProxyHeadersMiddleware
from open_webui.utils.trusted_header import TrustedHeaderValidationError, TrustedHeaderValidator
from starlette.requests import HTTPConnection


class Request:
    def __init__(self, headers=None, *, client=None, direct_peer=None):
        self.headers = headers or {}
        self.scope = {'client': client, 'extensions': {}}
        if direct_peer is not None:
            self.scope['extensions']['open_webui.direct_peer'] = direct_peer


def networks(*values: str):
    return tuple(ipaddress.ip_network(value, strict=False) for value in values)


def jwt_key(kid: str):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk.update({'kid': kid, 'use': 'sig', 'alg': 'RS256'})
    return private_key, {'keys': [jwk]}


def assertion(private_key, kid: str, email='user@example.com', **claims):
    payload = {'email': email, 'exp': int(time.time()) + 60, **claims}
    return jwt.encode(payload, private_key, algorithm='RS256', headers={'kid': kid})


@pytest.mark.asyncio
async def test_allow_ip_uses_direct_peer_instead_of_forwarded_client():
    validator = TrustedHeaderValidator(allow_ip_networks=networks('10.0.0.0/8', '2001:db8::/32'))

    await validator.validate(
        Request(client=('198.51.100.20', 1234), direct_peer=('10.0.0.2', 4321)),
        'user@example.com',
    )

    with pytest.raises(TrustedHeaderValidationError):
        await validator.validate(
            Request(client=('10.0.0.2', 1234), direct_peer=('198.51.100.20', 4321)),
            'user@example.com',
        )

    await validator.validate(
        Request(client=('198.51.100.20', 1234), direct_peer=('2001:db8::1', 4321)),
        'user@example.com',
    )

    with pytest.raises(TrustedHeaderValidationError):
        await validator.validate(
            Request(client=('10.0.0.2', 1234)),
            'user@example.com',
        )


def test_http_connection_supports_websocket_scope():
    connection = HTTPConnection(
        {
            'type': 'websocket',
            'headers': [],
            'client': ('10.0.0.2', 4321),
            'extensions': {'open_webui.direct_peer': ('10.0.0.2', 4321)},
        }
    )

    assert connection.scope['type'] == 'websocket'


@pytest.mark.asyncio
async def test_disabled_controls_preserve_trusted_header_behavior():
    await TrustedHeaderValidator().validate(
        Request(headers={}, client=('198.51.100.20', 1234)),
        'user@example.com',
    )


@pytest.mark.asyncio
async def test_jwt_assertion_validates_jwks_signature_claims_and_email():
    private_key, jwks = jwt_key('key-1')
    fetch_count = 0

    async def fetch_jwks(url, ssl):
        nonlocal fetch_count
        fetch_count += 1
        assert url == 'https://idp.example/jwks'
        return jwks

    validator = TrustedHeaderValidator(
        allow_ip_networks=networks('10.0.0.0/8'),
        assertion_header='X-JWT-Assertion',
        jwks_url='https://idp.example/jwks',
        audience='open-webui',
        issuer='https://idp.example',
        jwks_fetcher=fetch_jwks,
    )
    token = assertion(
        private_key,
        'key-1',
        aud='open-webui',
        iss='https://idp.example',
    )

    await validator.validate(
        Request(
            headers={'X-JWT-Assertion': f'Bearer {token}'},
            direct_peer=('10.0.0.2', 4321),
        ),
        'USER@example.com',
    )
    await validator.validate(
        Request(headers={'X-JWT-Assertion': token}, direct_peer=('10.0.0.2', 4321)),
        'user@example.com',
    )

    assert fetch_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('claims', 'email'),
    [
        ({'aud': 'another-application'}, 'user@example.com'),
        ({'aud': 'open-webui'}, 'other@example.com'),
        ({'aud': 'open-webui', 'exp': 0}, 'user@example.com'),
    ],
)
async def test_jwt_assertion_rejects_invalid_claims(claims, email):
    private_key, jwks = jwt_key('key-1')

    async def fetch_jwks(url, ssl):
        return jwks

    validator = TrustedHeaderValidator(
        assertion_header='X-JWT-Assertion',
        jwks_url='https://idp.example/jwks',
        audience='open-webui',
        jwks_fetcher=fetch_jwks,
    )
    token = assertion(private_key, 'key-1', **claims)

    with pytest.raises(TrustedHeaderValidationError):
        await validator.validate(
            Request(headers={'X-JWT-Assertion': token}),
            email,
        )


@pytest.mark.asyncio
async def test_jwt_audience_is_optional():
    private_key, jwks = jwt_key('key-1')

    async def fetch_jwks(url, ssl):
        return jwks

    validator = TrustedHeaderValidator(
        assertion_header='X-JWT-Assertion',
        jwks_url='https://idp.example/jwks',
        jwks_fetcher=fetch_jwks,
    )

    await validator.validate(
        Request(headers={'X-JWT-Assertion': assertion(private_key, 'key-1')}),
        'user@example.com',
    )


@pytest.mark.asyncio
async def test_jwt_assertion_requires_exp_and_the_assertion_header():
    private_key, jwks = jwt_key('key-1')

    async def fetch_jwks(url, ssl):
        return jwks

    validator = TrustedHeaderValidator(
        assertion_header='X-JWT-Assertion',
        jwks_url='https://idp.example/jwks',
        jwks_fetcher=fetch_jwks,
    )
    missing_exp = jwt.encode(
        {'email': 'user@example.com'},
        private_key,
        algorithm='RS256',
        headers={'kid': 'key-1'},
    )

    with pytest.raises(TrustedHeaderValidationError):
        await validator.validate(Request(), 'user@example.com')
    with pytest.raises(TrustedHeaderValidationError):
        await validator.validate(
            Request(headers={'X-JWT-Assertion': missing_exp}),
            'user@example.com',
        )


@pytest.mark.asyncio
async def test_unknown_kid_refreshes_jwks_once_after_throttle(monkeypatch):
    first_private_key, first_jwks = jwt_key('key-1')
    second_private_key, second_jwks = jwt_key('key-2')
    fetches = 0
    now = 100.0

    async def fetch_jwks(url, ssl):
        nonlocal fetches
        fetches += 1
        if fetches == 1:
            return first_jwks
        return {'keys': first_jwks['keys'] + second_jwks['keys']}

    monkeypatch.setattr('open_webui.utils.trusted_header.time.monotonic', lambda: now)
    validator = TrustedHeaderValidator(
        assertion_header='X-JWT-Assertion',
        jwks_url='https://idp.example/jwks',
        jwks_cache_ttl=300,
        jwks_fetcher=fetch_jwks,
    )
    await validator.validate(
        Request(headers={'X-JWT-Assertion': assertion(first_private_key, 'key-1')}),
        'user@example.com',
    )

    rotated_request = Request(headers={'X-JWT-Assertion': assertion(second_private_key, 'key-2')})
    with pytest.raises(TrustedHeaderValidationError):
        await validator.validate(rotated_request, 'user@example.com')

    now = 131.0
    await validator.validate(rotated_request, 'user@example.com')
    assert fetches == 2


@pytest.mark.asyncio
async def test_jwks_cache_refreshes_after_configured_ttl(monkeypatch):
    private_key, jwks = jwt_key('key-1')
    fetches = 0
    now = 100.0

    async def fetch_jwks(url, ssl):
        nonlocal fetches
        fetches += 1
        return jwks

    monkeypatch.setattr('open_webui.utils.trusted_header.time.monotonic', lambda: now)
    validator = TrustedHeaderValidator(
        assertion_header='X-JWT-Assertion',
        jwks_url='https://idp.example/jwks',
        jwks_cache_ttl=60,
        jwks_fetcher=fetch_jwks,
    )
    request = Request(headers={'X-JWT-Assertion': assertion(private_key, 'key-1')})

    await validator.validate(request, 'user@example.com')
    now = 161.0
    await validator.validate(request, 'user@example.com')

    assert fetches == 2


@pytest.mark.asyncio
async def test_jwks_fetch_failure_is_rejected():
    private_key, _ = jwt_key('key-1')

    async def fetch_jwks(url, ssl):
        raise OSError('identity provider unavailable')

    validator = TrustedHeaderValidator(
        assertion_header='X-JWT-Assertion',
        jwks_url='https://idp.example/jwks',
        jwks_fetcher=fetch_jwks,
    )

    with pytest.raises(TrustedHeaderValidationError):
        await validator.validate(
            Request(headers={'X-JWT-Assertion': assertion(private_key, 'key-1')}),
            'user@example.com',
        )


@pytest.mark.asyncio
async def test_proxy_headers_preserve_direct_peer_before_rewrite():
    captured_scope = None

    async def app(scope, receive, send):
        nonlocal captured_scope
        captured_scope = scope

    middleware = DirectPeerProxyHeadersMiddleware(app, trusted_hosts='10.0.0.0/8')
    scope = {
        'type': 'http',
        'client': ('10.0.0.10', 1234),
        'headers': [(b'x-forwarded-for', b'198.51.100.20')],
    }

    await middleware(scope, None, None)

    assert captured_scope['client'] == ('198.51.100.20', 0)
    assert captured_scope['extensions']['open_webui.direct_peer'] == ('10.0.0.10', 1234)
