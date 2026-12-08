from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

import aiohttp
import jwt

log = logging.getLogger(__name__)


class TrustedHeaderValidationError(Exception):
    pass


class TrustedHeaderValidator:
    def __init__(
        self,
        *,
        allow_ip_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
        assertion_header: str | None = None,
        jwks_url: str | None = None,
        jwks_cache_ttl: float = 300,
        audience: str | None = None,
        algorithms: tuple[str, ...] = ('RS256',),
        issuer: str | None = None,
        email_claim: str = 'email',
        ssl: Any = True,
        jwks_fetcher: Callable[[str, Any], Awaitable[dict[str, Any]]] | None = None,
    ) -> None:
        self.allow_ip_networks = allow_ip_networks
        self.assertion_header = assertion_header.strip() if assertion_header else None
        self.jwks_url = jwks_url
        self.jwks_cache_ttl = jwks_cache_ttl
        self.audience = audience
        self.algorithms = list(algorithms)
        self.issuer = issuer
        self.email_claim = email_claim
        self.ssl = ssl
        self._jwks_fetcher = jwks_fetcher or self._fetch_jwks
        self._jwks: jwt.PyJWKSet | None = None
        self._jwks_expires_at = 0.0
        self._last_jwks_fetch_at = 0.0
        self._jwks_lock = asyncio.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.allow_ip_networks or self.assertion_header)

    async def validate(self, request, expected_email: str) -> None:
        if self.allow_ip_networks:
            self._validate_source_ip(request.scope)

        if self.assertion_header:
            await self._validate_assertion(request, expected_email)

    def _validate_source_ip(self, scope: dict[str, Any]) -> None:
        extensions = scope.get('extensions', {})
        client = extensions['open_webui.direct_peer'] if 'open_webui.direct_peer' in extensions else scope.get('client')
        if not client:
            raise TrustedHeaderValidationError('Request source address is unavailable')

        try:
            address = ipaddress.ip_address(client[0])
        except (IndexError, KeyError, TypeError, ValueError) as e:
            raise TrustedHeaderValidationError('Invalid request source address') from e

        candidates = [address]
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            candidates.append(address.ipv4_mapped)
        if not any(candidate in network for candidate in candidates for network in self.allow_ip_networks):
            raise TrustedHeaderValidationError('Request source address is not allowed')

    async def _validate_assertion(self, request, expected_email: str) -> None:
        token = request.headers.get(self.assertion_header or '', '')
        if token.lower().startswith('bearer '):
            token = token[7:].strip()
        if not token or len(token) > 8192:
            raise TrustedHeaderValidationError('JWT assertion is missing or too large')

        try:
            header = jwt.get_unverified_header(token)
            kid = header.get('kid')
            algorithm = header.get('alg')
            if not isinstance(kid, str) or not kid or not isinstance(algorithm, str):
                raise jwt.InvalidTokenError('JWT assertion must include kid and alg')
            if algorithm not in self.algorithms:
                raise jwt.InvalidAlgorithmError('JWT assertion uses a disallowed algorithm')

            signing_key = await self._get_signing_key(kid, algorithm)
            required_claims = ['exp', self.email_claim]
            options = {'require': required_claims, 'verify_aud': bool(self.audience)}
            if self.audience:
                options['require'].append('aud')
            if self.issuer:
                options['require'].append('iss')

            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=self.algorithms,
                audience=self.audience,
                issuer=self.issuer,
                options=options,
            )
        except (jwt.PyJWTError, aiohttp.ClientError, TimeoutError, ValueError) as e:
            raise TrustedHeaderValidationError('Invalid JWT assertion') from e

        assertion_email = claims.get(self.email_claim)
        if not isinstance(assertion_email, str) or assertion_email.lower() != expected_email.lower():
            raise TrustedHeaderValidationError('JWT assertion email does not match')

    async def _get_signing_key(self, kid: str, algorithm: str):
        async with self._jwks_lock:
            now = time.monotonic()
            key = self._find_signing_key(kid, algorithm)
            if key and now < self._jwks_expires_at:
                return key

            refresh_interval = min(30, self.jwks_cache_ttl)
            if self._last_jwks_fetch_at and now - self._last_jwks_fetch_at < refresh_interval:
                raise TrustedHeaderValidationError('JWKS refresh is throttled')

            self._last_jwks_fetch_at = now
            try:
                jwks = await self._jwks_fetcher(self.jwks_url or '', self.ssl)
                if not isinstance(jwks, dict) or not isinstance(jwks.get('keys'), list):
                    raise jwt.InvalidKeyError('Invalid JWKS response')
                for key in jwks.get('keys', []):
                    if not isinstance(key, dict) or key.get('kty') == 'oct' or 'd' in key:
                        raise jwt.InvalidKeyError('JWKS must contain public asymmetric keys')
                self._jwks = jwt.PyJWKSet.from_dict(jwks)
            except (
                aiohttp.ClientError,
                TimeoutError,
                OSError,
                ValueError,
                json.JSONDecodeError,
                jwt.PyJWTError,
            ) as e:
                log.warning('Unable to refresh trusted-header JWKS: %s', type(e).__name__)
                raise TrustedHeaderValidationError('Unable to refresh JWKS') from e

            self._jwks_expires_at = time.monotonic() + self.jwks_cache_ttl
            key = self._find_signing_key(kid, algorithm)
            if not key:
                raise TrustedHeaderValidationError('No signing key matches JWT assertion kid')
            return key

    def _find_signing_key(self, kid: str, algorithm: str):
        if self._jwks is None:
            return None
        return next(
            (
                key
                for key in self._jwks.keys
                if key.key_id == kid and key.algorithm_name == algorithm and key.public_key_use in {'sig', None}
            ),
            None,
        )

    @staticmethod
    async def _fetch_jwks(url: str, ssl: Any) -> dict[str, Any]:
        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(trust_env=True, timeout=timeout) as session:
            async with session.get(url, ssl=ssl, allow_redirects=False) as response:
                response.raise_for_status()
                body = await response.content.read(1024 * 1024 + 1)
                if len(body) > 1024 * 1024:
                    raise ValueError('JWKS response is too large')
                return json.loads(body)
