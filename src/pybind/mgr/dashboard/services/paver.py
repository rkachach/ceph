# -*- coding: utf-8 -*-
"""
Backend logic for the Paver (AI assistant) integration.

Paver is an OIDC Relying Party: it validates an access token (aud=paver-ceph)
issued by the node-oidc-provider. Tokens are obtained with an OAuth 2.0 Token
Exchange (RFC 8693) in which the Dashboard JWT is the subject token:

    POST <PAVER_OIDC_URL>/token
        grant_type=urn:ietf:params:oauth:grant-type:token-exchange
        client_id=paver-ceph-embed
        subject_token=<Dashboard JWT>
        subject_token_type=urn:ietf:params:oauth:token-type:jwt
        scope=openid profile email
        audience=paver-ceph

The provider validates the Dashboard JWT, then mints an access token with
sub=<dashboard username> and aud=paver-ceph.

Configuration (``ceph dashboard set-paver-url``):
    PAVER_URL            Paver server base URL.
    PAVER_OIDC_URL       OIDC provider base URL; defaults to PAVER_URL.
"""

import base64
import json
import logging
import time
import urllib.parse
from typing import Dict, Iterator, Mapping, NamedTuple, Optional, Union

import requests
import requests.exceptions
import requests.packages.urllib3  # type: ignore[import-untyped]

# SSL verification is disabled for the Paver server connection (internal
# fixed URL). Suppress the per-request InsecureRequestWarning that requests
# would otherwise emit to avoid flooding the mgr log.
# TODO: replace with mgmt-gateway support
requests.packages.urllib3.disable_warnings(  # nosec
    requests.packages.urllib3.exceptions.InsecureRequestWarning)

from ..exceptions import DashboardException
from ..plugins.ttl_cache import TTLCache
from ..settings import Settings

logger = logging.getLogger(__name__)

COMPONENT = 'paver'

# Chunk size for SSE / streaming responses.
STREAM_CHUNK = 8192
# Streaming (SSE) responses can stay open for a long time.
PAVER_TIMEOUT = 120

# A cached token is discarded when it expires within this many seconds.
TOKEN_EXPIRY_MARGIN = 60
# Tokens are cached per Dashboard user. The TTL and the size cap bound the
# cache so it cannot grow without limit as users come and go.
TOKEN_CACHE_TTL = 3600
TOKEN_CACHE_MAXSIZE = 256

# Browser headers that must not be forwarded to Paver: host/proxy-specific
# ones, and the Dashboard's own credentials (JWT in Authorization / Cookie).
STRIP_REQUEST_HEADERS = frozenset([
    'authorization', 'cookie', 'host', 'origin', 'referer',
    'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto',
])

# Content-Type values that indicate a streaming response.
STREAMING_CONTENT_TYPES = ('text/event-stream', 'application/x-ndjson', 'application/stream')

API_TENANT_PREFIXES = ('paver/', 'maclean/')

# Paver has no account-list endpoint (an IBM Cloud concept) but the MFE calls
# it on startup, so the Dashboard answers it locally.
ACCOUNTS_PATH = 'account/coe/v2/accounts'
WHOAMI_PATH = 'whoami'
WHOAMI_SESSION_SECONDS = 8 * 3600


class PaverProxyResponse(NamedTuple):
    status: int
    content_type: str
    # bytes for buffered responses, a chunk iterator for streaming ones.
    body: Union[bytes, Iterator[bytes]]
    streaming: bool


class PaverService:
    _token_cache = TTLCache('paver_tokens', TOKEN_CACHE_TTL, TOKEN_CACHE_MAXSIZE)
    # Shared session for connection pooling. A new session is created whenever
    # the Paver base URL changes so stale connections are not reused.
    _session: Optional['requests.Session'] = None
    _session_base_url: str = ''

    # ── configuration ────────────────────────────────────────────────────────

    @staticmethod
    def get_base_url() -> str:
        return (Settings.PAVER_URL or '').rstrip('/')

    @classmethod
    def require_base_url(cls) -> str:
        base = cls.get_base_url()
        if not base:
            raise DashboardException(msg='Paver is not configured: set PAVER_URL',
                                     http_status_code=503, component=COMPONENT)
        return base

    @classmethod
    def get_oidc_url(cls) -> str:
        return (Settings.PAVER_OIDC_URL or '').rstrip('/') or cls.get_base_url()

    # ── token management ─────────────────────────────────────────────────────

    @staticmethod
    def _parse_token_exp(token: str) -> float:
        """Decode the exp claim from a JWT without verifying the signature."""
        try:
            segment = token.split('.')[1]
            segment += '=' * (-len(segment) % 4)
            payload = json.loads(base64.urlsafe_b64decode(segment))
            return float(payload.get('exp', 0))
        except (IndexError, ValueError, TypeError, AttributeError):
            return 0.0

    @classmethod
    def _exchange_token(cls, dashboard_jwt: str) -> str:
        """RFC 8693 token exchange. Returns the access token, or '' on failure."""
        oidc_base = cls.get_oidc_url()
        if not oidc_base:
            logger.error('Paver: PAVER_URL/PAVER_OIDC_URL is not configured, '
                         'cannot exchange token')
            return ''

        token_url = '{}/token'.format(oidc_base)
        data = urllib.parse.urlencode({
            'grant_type': 'urn:ietf:params:oauth:grant-type:token-exchange',
            'client_id': 'paver-ceph-embed',
            'subject_token': dashboard_jwt,
            'subject_token_type': 'urn:ietf:params:oauth:token-type:jwt',
            'scope': 'openid profile email',
            'audience': 'paver-ceph',
        })

        try:
            resp = cls._get_session().post(
                token_url,
                data=data,
                headers={'Content-Type': 'application/x-www-form-urlencoded'},
                timeout=PAVER_TIMEOUT,
            )
            resp_body = resp.content
        except requests.exceptions.RequestException as exc:
            logger.error('Paver: token exchange request failed: %s', exc)
            return ''

        if resp.status_code != 200:
            logger.error('Paver: token exchange returned HTTP %s', resp.status_code)
            return ''

        try:
            data = json.loads(resp_body)
        except ValueError:
            logger.error('Paver: token exchange response is not JSON')
            return ''

        # The access_token carries aud:paver-ceph, which Paver validates.
        # The id_token has aud:paver-ceph-embed and is rejected by the Paver API.
        access_token = data.get('access_token', '') if isinstance(data, dict) else ''
        if not access_token:
            logger.error('Paver: token exchange response is missing access_token')
        return access_token

    @classmethod
    def get_bearer_token(cls, username: str, dashboard_jwt: Optional[str]) -> str:
        """
        Return a valid OIDC access token for the Dashboard user, exchanging the
        Dashboard JWT when there is no usable cached one.

        :raises DashboardException: 503 if the exchange fails.
        """
        try:
            cached = cls._token_cache[username]
            if cached['exp'] > time.time() + TOKEN_EXPIRY_MARGIN:
                return cached['token']
        except KeyError:
            pass

        token = cls._exchange_token(dashboard_jwt) if dashboard_jwt else ''
        if not token:
            raise DashboardException(
                msg='Paver token exchange failed; check the PAVER_OIDC_URL setting',
                http_status_code=503, component=COMPONENT)
        cls._token_cache[username] = {'token': token, 'exp': cls._parse_token_exp(token)}
        logger.info('Paver: token exchange succeeded for user=%s', username)
        return token

    @classmethod
    def invalidate_token(cls, username: str) -> None:
        """Drop the cached token so the next request re-exchanges."""
        cls._token_cache.pop(username)
        logger.info('Paver: invalidated cached token for user=%s', username)

    @classmethod
    def clear_token_cache(cls) -> None:
        cls._token_cache.clear()

    # ── local stubs ──────────────────────────────────────────────────────────

    @staticmethod
    def is_accounts_path(path: str) -> bool:
        return path.startswith(ACCOUNTS_PATH)

    @staticmethod
    def accounts_payload() -> Dict:
        return {'resources': [], 'total_count': 0, 'limit': 100, 'offset': 0}

    @staticmethod
    def whoami_payload(username: str) -> Dict:
        now = int(time.time())
        return {
            'iam_id': 'openid:{}'.format(username), 'session_id': username,
            'c0_session_id': username, 'name': username,
            'preferred_username': username, 'email': '',
            'iat': now, 'exp': now + WHOAMI_SESSION_SECONDS,
            'session_exp_next': now + WHOAMI_SESSION_SECONDS,
            'session_exp_max': now + WHOAMI_SESSION_SECONDS,
        }

    # ── paver URLs ────────────────────────────────────────────────────────

    @classmethod
    def assets_url(cls, path: str, query_string: str = '') -> str:
        return cls._with_query(
            '{}/cai/assets/{}'.format(cls.require_base_url(), path), query_string)

    @classmethod
    def api_url(cls, path: str, query_string: str = '') -> str:
        base = cls.require_base_url()
        if path.startswith(API_TENANT_PREFIXES):
            rest = path.split('/', 1)[1]  # drop "paver/" or "maclean/"
            url = '{}/paver/api/{}'.format(base, rest)
        else:
            url = '{}/cai/api/{}'.format(base, path)
        return cls._with_query(url, query_string)

    @staticmethod
    def _with_query(url: str, query_string: str) -> str:
        return '{}?{}'.format(url, query_string) if query_string else url

    # ── HTTP plumbing ────────────────────────────────────────────────────────

    @classmethod
    def _get_session(cls) -> 'requests.Session':
        """Return the shared session, recreating it if the base URL has changed."""
        base_url = cls.get_base_url()
        if cls._session is None or cls._session_base_url != base_url:
            if cls._session is not None:
                cls._session.close()
            session = requests.Session()
            session.verify = False  # nosec
            cls._session = session
            cls._session_base_url = base_url
        return cls._session

    @staticmethod
    def build_paver_headers(request_headers: Mapping[str, str],
                               bearer_token: Optional[str] = None) -> Dict[str, str]:
        """Forward browser headers minus STRIP_REQUEST_HEADERS, plus an optional Bearer token."""
        headers = {
            name: value for name, value in request_headers.items()
            if name.lower() not in STRIP_REQUEST_HEADERS
        }
        if bearer_token:
            headers['Authorization'] = 'Bearer {}'.format(bearer_token)
        return headers

    @classmethod
    def forward(cls, paver_url: str, method: str, body: Optional[bytes],
                request_headers: Mapping[str, str],
                bearer_token: Optional[str] = None) -> PaverProxyResponse:
        """
        Proxy one request to the Paver server.

        SSE / NDJSON responses are returned as a chunk iterator; everything
        else is buffered. The session is shared across calls for connection
        pooling; SSE responses keep their connection open until the stream ends
        or the caller abandons the iterator.

        :raises DashboardException: 502 if Paver cannot be reached.
        """
        headers = cls.build_paver_headers(request_headers, bearer_token)
        try:
            resp = cls._get_session().request(
                method, paver_url,
                data=body,
                headers=headers,
                timeout=PAVER_TIMEOUT,
                stream=True,
                allow_redirects=False,
            )
        except requests.exceptions.RequestException as exc:
            logger.error('Paver proxy connection error %s %s: %s', method, paver_url, exc)
            raise DashboardException(msg='Paver is unreachable',
                                     http_status_code=502, component=COMPONENT) from exc

        content_type = resp.headers.get('Content-Type', 'application/json')
        logger.info('Paver %s %s | HTTP %s | Content-Type: %s',
                    method, paver_url, resp.status_code, content_type)

        if resp.status_code >= 400:
            body_bytes = resp.content  # buffers and releases the connection back to the pool
            logger.warning('Paver server %s for %s %s', resp.status_code, method, paver_url)
            logger.debug('Paver server error body: %s', body_bytes[:500])
            return PaverProxyResponse(resp.status_code, content_type, body_bytes, False)

        if any(ct in content_type for ct in STREAMING_CONTENT_TYPES):
            def _stream() -> Iterator[bytes]:
                try:
                    yield from resp.iter_content(STREAM_CHUNK)
                finally:
                    resp.close()

            return PaverProxyResponse(resp.status_code, content_type, _stream(), True)

        body_bytes = resp.content
        return PaverProxyResponse(resp.status_code, content_type, body_bytes, False)
