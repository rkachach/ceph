# -*- coding: utf-8 -*-
import base64
import json
import time
import unittest
from typing import Callable, Dict, List, Optional
from unittest.mock import Mock, patch

import requests

from .. import mgr
from ..controllers.paver import PaverApi, PaverAssets
from ..exceptions import DashboardException
from ..services.auth import AuthType, JwtManager
from ..services.paver import PaverService
from ..tests import ControllerTestCase

PAVER = 'https://paver.example.com'
OIDC = 'http://oidc.example.com:8080'


def make_jwt(exp: float) -> str:
    def seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b'=').decode()
    return '{}.{}.sig'.format(seg({'alg': 'none'}), seg({'exp': exp}))


class FakeSettings:
    PAVER_URL = PAVER
    PAVER_OIDC_URL = OIDC


class FakeResponse:
    """Minimal stand-in for a requests.Response."""

    def __init__(self, status=200, body=b'{}', content_type='application/json',
                 chunks=None):
        self.status_code = status
        self._body = body
        self._chunks = list(chunks) if chunks is not None else None
        self.headers = {'Content-Type': content_type}

    @property
    def content(self):
        return self._body

    def iter_content(self, chunk_size=None):  # pylint: disable=unused-argument
        if self._chunks is not None:
            yield from self._chunks
        else:
            if self._body:
                yield self._body

    def close(self):
        pass


class FakeSession:
    """
    Stand-in for requests.Session.  Records every outgoing call in *calls*
    and delegates to a handler to produce a FakeResponse.
    """

    def __init__(self, handler: Callable[[Dict], FakeResponse], calls: List[Dict]):
        self._handler = handler
        self._calls = calls

    def _record(self, method: str, url: str, **kwargs) -> FakeResponse:
        body = kwargs.get('data')
        if isinstance(body, str):
            body = body.encode()
        call = {
            'method': method.upper(),
            'url': url,
            'body': body,
            'headers': dict(kwargs.get('headers') or {}),
        }
        self._calls.append(call)
        resp = self._handler(call)
        if resp is None:
            raise requests.exceptions.ConnectionError('fake: no response')
        return resp

    def post(self, url, **kwargs):
        return self._record('POST', url, **kwargs)

    def request(self, method, url, **kwargs):
        return self._record(method, url, **kwargs)

    def close(self):
        pass


class PaverTestMixin:
    """Routes PaverService's outgoing HTTP to a handler instead of the network."""

    exchange_count = 0
    token_exp = 0.0
    exchange_status = 200
    paver_status = 200
    paver_error: Optional[requests.exceptions.RequestException] = None
    paver_response: Optional[FakeResponse] = None
    calls: List[Dict] = []

    def setUpPaver(self):  # noqa: N802 pylint: disable=invalid-name
        self.calls = []
        self.exchange_count = 0
        self.token_exp = time.time() + 3600
        self.exchange_status = 200
        self.paver_status = 200
        self.paver_error = None
        self.paver_response = None
        PaverService.clear_token_cache()
        # Reset the shared session so each test starts clean.
        PaverService._session = None
        PaverService._session_base_url = ''

        settings_patch = patch('dashboard.services.paver.Settings', FakeSettings)
        settings_patch.start()
        self.addCleanup(settings_patch.stop)  # type: ignore

        session_patch = patch.object(
            PaverService, '_get_session',
            side_effect=lambda: FakeSession(self._handle, self.calls))
        session_patch.start()
        self.addCleanup(session_patch.stop)  # type: ignore

    def _handle(self, call: Dict) -> FakeResponse:
        if self.paver_error:
            raise self.paver_error
        if call['url'].endswith('/token'):
            self.exchange_count += 1
            if self.exchange_status != 200:
                return FakeResponse(self.exchange_status, b'boom')
            return FakeResponse(
                200, json.dumps({'access_token': make_jwt(self.token_exp)}).encode())
        if self.paver_response is not None:
            return self.paver_response
        return FakeResponse(self.paver_status, b'{"ok": true}')

    def paver_calls(self):
        return [c for c in self.calls if not c['url'].endswith('/token')]


class PaverServiceTest(PaverTestMixin, unittest.TestCase):
    def setUp(self):
        self.setUpPaver()

    def test_base_url_is_normalised(self):
        with patch.object(FakeSettings, 'PAVER_URL', PAVER + '/'):
            self.assertEqual(PaverService.get_base_url(), PAVER)

    def test_require_base_url_unconfigured_is_503(self):
        with patch.object(FakeSettings, 'PAVER_URL', ''):
            with self.assertRaises(DashboardException) as ctx:
                PaverService.require_base_url()
        self.assertEqual(ctx.exception.status, 503)

    def test_oidc_url_falls_back_to_paver_url(self):
        with patch.object(FakeSettings, 'PAVER_OIDC_URL', ''):
            self.assertEqual(PaverService.get_oidc_url(), PAVER)
        self.assertEqual(PaverService.get_oidc_url(), OIDC)

    def test_api_and_assets_url_mapping(self):
        # paver/ and maclean/ prefixes are routed via /paver/api/ so that
        # paver's nginx proxies /paver/api/* -> paver-server /api/*.
        self.assertEqual(PaverService.api_url('paver/v1/x', 'a=1'),
                         PAVER + '/paver/api/v1/x?a=1')
        self.assertEqual(PaverService.api_url('maclean/v1/x', 'a=1'),
                         PAVER + '/paver/api/v1/x?a=1')
        self.assertEqual(PaverService.api_url('ai/y'), PAVER + '/cai/api/ai/y')
        # A look-alike first segment is not a Paver API prefix.
        self.assertEqual(PaverService.api_url('paverx/y'), PAVER + '/cai/api/paverx/y')
        self.assertEqual(PaverService.assets_url('static/js/a.js'),
                         PAVER + '/cai/assets/static/js/a.js')

    def test_parse_token_exp(self):
        # pylint: disable=protected-access
        self.assertEqual(PaverService._parse_token_exp(make_jwt(1234)), 1234.0)
        self.assertEqual(PaverService._parse_token_exp('garbage'), 0.0)

    def test_paver_headers_drop_dashboard_credentials(self):
        headers = PaverService.build_paver_headers(
            {'Cookie': 'token=secret', 'Authorization': 'Bearer dash', 'Host': 'h',
             'Accept': 'text/html'}, bearer_token='oidc')
        self.assertEqual(headers, {'Accept': 'text/html', 'Authorization': 'Bearer oidc'})

    def test_token_is_cached_per_user(self):
        t1 = PaverService.get_bearer_token('alice', 'jwt')
        t2 = PaverService.get_bearer_token('alice', 'jwt')
        self.assertEqual(t1, t2)
        self.assertEqual(self.exchange_count, 1)
        PaverService.get_bearer_token('bob', 'jwt')
        self.assertEqual(self.exchange_count, 2)

    def test_token_close_to_expiry_is_re_exchanged(self):
        self.token_exp = time.time() + 30  # inside the 60 s margin
        PaverService.get_bearer_token('alice', 'jwt')
        PaverService.get_bearer_token('alice', 'jwt')
        self.assertEqual(self.exchange_count, 2)

    def test_invalidate_forces_re_exchange(self):
        PaverService.get_bearer_token('alice', 'jwt')
        PaverService.invalidate_token('alice')
        PaverService.invalidate_token('never-cached')  # must not raise
        PaverService.get_bearer_token('alice', 'jwt')
        self.assertEqual(self.exchange_count, 2)

    def test_exchange_failure_is_503(self):
        self.exchange_status = 500
        with self.assertRaises(DashboardException) as ctx:
            PaverService.get_bearer_token('alice', 'jwt')
        self.assertEqual(ctx.exception.status, 503)
        # A failed exchange is not cached.
        self.exchange_status = 200
        PaverService.get_bearer_token('alice', 'jwt')
        self.assertEqual(self.exchange_count, 2)

    def test_exchange_unreachable_is_503(self):
        self.paver_error = requests.exceptions.ConnectionError('connection refused')
        with self.assertRaises(DashboardException) as ctx:
            PaverService.get_bearer_token('alice', 'jwt')
        self.assertEqual(ctx.exception.status, 503)

    def test_missing_dashboard_jwt_is_503(self):
        with self.assertRaises(DashboardException) as ctx:
            PaverService.get_bearer_token('alice', None)
        self.assertEqual(ctx.exception.status, 503)
        self.assertEqual(self.exchange_count, 0)

    def test_token_cache_is_bounded(self):
        # pylint: disable=protected-access
        cache = PaverService._token_cache
        with patch.object(cache, 'maxsize', 2):
            for user in ('a', 'b', 'c'):
                PaverService.get_bearer_token(user, 'jwt')
        self.assertEqual(len(cache.cache), 2)

    def test_token_cache_entries_expire(self):
        PaverService.get_bearer_token('alice', 'jwt')
        with patch('dashboard.plugins.ttl_cache.time', return_value=time.time() + 10 ** 6):
            PaverService.get_bearer_token('alice', 'jwt')
        self.assertEqual(self.exchange_count, 2)

    def test_forward_unreachable_is_502(self):
        self.paver_error = requests.exceptions.ConnectionError('down')
        with self.assertRaises(DashboardException) as ctx:
            PaverService.forward(PAVER + '/cai/api/x', 'GET', None, {})
        self.assertEqual(ctx.exception.status, 502)


class PaverControllerTest(PaverTestMixin, ControllerTestCase):
    @classmethod
    def setup_server(cls):
        cls.setup_controllers([PaverApi, PaverAssets], cp_config={
            'tools.authenticate.on': True,
            'tools.json_in.on': False,
        })

    def setUp(self):
        self.setUpPaver()
        mgr.SSO_DB.protocol = AuthType.LOCAL
        # AuthManagerTool reads the 'cross_origin_url' option when rejecting a request.
        module_option = patch.object(mgr, 'get_module_option', return_value='')
        module_option.start()
        self.addCleanup(module_option.stop)
        user = Mock()
        user.username = 'alice'
        get_user = patch.object(
            JwtManager, 'get_user',
            side_effect=lambda token: user if token == 'good' else None)
        get_user.start()
        self.addCleanup(get_user.stop)

    def _paver_get(self, url, token='good', method='GET', body=None, extra=None):
        headers = list(extra or [])
        if token:
            headers.append(('Cookie', 'token={}'.format(token)))
        if body is not None:
            headers.append(('Content-Length', str(len(body))))
        self.getPage(url, method=method, headers=headers, body=body)

    # ── authentication ───────────────────────────────────────────────────────

    def test_api_requires_dashboard_session(self):
        self._paver_get('/cai/api/ai/anything', token=None)
        self.assertStatus(401)
        self.assertEqual(self.calls, [])

    def test_api_rejects_invalid_session(self):
        self._paver_get('/cai/api/ai/anything', token='bad')
        self.assertStatus(401)
        self.assertEqual(self.calls, [])

    def test_assets_require_dashboard_session(self):
        self._paver_get('/cai/assets/static/js/a.js', token=None)
        self.assertStatus(401)
        self.assertEqual(self.calls, [])

    # ── local stubs ──────────────────────────────────────────────────────────

    def test_whoami_is_answered_locally(self):
        self._paver_get('/cai/api/whoami')
        self.assertStatus(200)
        body = self.json_body()
        self.assertEqual(body['name'], 'alice')
        self.assertEqual(body['iam_id'], 'openid:alice')
        self.assertEqual(self.calls, [])

    def test_whoami_works_when_paver_not_configured(self):
        with patch.object(FakeSettings, 'PAVER_URL', ''):
            self._paver_get('/cai/api/whoami')
        self.assertStatus(200)

    def test_accounts_is_answered_locally(self):
        self._paver_get('/cai/api/account/coe/v2/accounts')
        self.assertStatus(200)
        self.assertEqual(self.json_body()['resources'], [])
        self.assertEqual(self.calls, [])

    # ── 503: not configured / token exchange failed ─────────────────────────

    def test_api_paver_not_configured_is_503(self):
        with patch.object(FakeSettings, 'PAVER_URL', ''):
            self._paver_get('/cai/api/ai/x')
        self.assertStatus(503)
        self.assertEqual(self.calls, [])

    def test_assets_paver_not_configured_is_503(self):
        with patch.object(FakeSettings, 'PAVER_URL', ''):
            self._paver_get('/cai/assets/static/js/a.js')
        self.assertStatus(503)
        self.assertEqual(self.calls, [])

    def test_token_exchange_failure_is_503(self):
        self.exchange_status = 500
        self._paver_get('/cai/api/ai/x')
        self.assertStatus(503)
        self.assertEqual(self.paver_calls(), [])

    def test_oidc_not_configured_and_no_paver_url_is_503(self):
        with patch.object(FakeSettings, 'PAVER_URL', ''), \
                patch.object(FakeSettings, 'PAVER_OIDC_URL', ''):
            self._paver_get('/cai/api/ai/x')
        self.assertStatus(503)

    # ── 401 from paver ───────────────────────────────────────────────────────

    def test_paver_401_is_relayed_and_invalidates_cached_token(self):
        self.paver_status = 401
        self._paver_get('/cai/api/ai/x')
        self.assertStatus(401)
        self.assertEqual(self.exchange_count, 1)

        # The cached token was dropped, so the next request exchanges again.
        self.paver_status = 200
        self._paver_get('/cai/api/ai/x')
        self.assertStatus(200)
        self.assertEqual(self.exchange_count, 2)

        # ...and that fresh token is cached again.
        self._paver_get('/cai/api/ai/x')
        self.assertEqual(self.exchange_count, 2)

    def test_paver_error_status_and_body_are_relayed(self):
        self.paver_status = 404
        self._paver_get('/cai/api/ai/x')
        self.assertStatus(404)

    def test_unreachable_paver_is_502(self):
        PaverService.get_bearer_token('alice', 'good')  # warm the token cache
        self.paver_error = requests.exceptions.ConnectionError('down')
        self._paver_get('/cai/api/ai/x')
        self.assertStatus(502)

    # ── proxying ─────────────────────────────────────────────────────────────

    def test_api_request_is_proxied_with_exchanged_bearer(self):
        self._paver_get('/cai/api/ai/chat?stream=1', extra=[('Accept', 'application/json')])
        self.assertStatus(200)
        self.assertJsonBody({'ok': True})

        (exchange,) = [c for c in self.calls if c['url'].endswith('/token')]
        self.assertEqual(exchange['url'], OIDC + '/token')
        self.assertIn(b'subject_token=good', exchange['body'])

        (paver,) = self.paver_calls()
        self.assertEqual(paver['url'], PAVER + '/cai/api/ai/chat?stream=1')
        self.assertTrue(paver['headers']['Authorization'].startswith('Bearer '))
        self.assertNotIn('Cookie', paver['headers'])
        self.assertNotIn('good', json.dumps(paver['headers']))

    def test_paver_path_maps_to_paver_api_prefix(self):
        self._paver_get('/cai/api/paver/v1/conversations?limit=20&offset=0')
        self.assertStatus(200)
        (paver,) = self.paver_calls()
        self.assertEqual(paver['url'],
                         PAVER + '/paver/api/v1/conversations?limit=20&offset=0')

    def test_maclean_path_maps_to_paver_api_prefix(self):
        self._paver_get('/cai/api/maclean/v1/conversations?limit=20&offset=0')
        self.assertStatus(200)
        (paver,) = self.paver_calls()
        self.assertEqual(paver['url'],
                         PAVER + '/paver/api/v1/conversations?limit=20&offset=0')

    def test_post_body_is_forwarded_verbatim(self):
        self._paver_get('/cai/api/ai/chat', method='POST', body=b'{"q": "hi"}',
                        extra=[('Content-Type', 'application/json')])
        self.assertStatus(200)
        (paver,) = self.paver_calls()
        self.assertEqual(paver['method'], 'POST')
        self.assertEqual(paver['body'], b'{"q": "hi"}')

    def test_assets_are_proxied_without_bearer(self):
        self._paver_get('/cai/assets/static/js/a.js?v=2')
        self.assertStatus(200)
        self.assertEqual(len(self.calls), 1)
        paver = self.calls[0]
        self.assertEqual(paver['url'], PAVER + '/cai/assets/static/js/a.js?v=2')
        self.assertNotIn('Authorization', paver['headers'])
        self.assertEqual(self.exchange_count, 0)

    def test_streaming_response_is_streamed(self):
        self.paver_response = FakeResponse(
            200, content_type='text/event-stream', chunks=[b'data: 1\n\n', b'data: 2\n\n'])
        self._paver_get('/cai/api/ai/chat/stream')
        self.assertStatus(200)
        self.assertEqual(self.body, b'data: 1\n\ndata: 2\n\n')
        self.assertHeader('X-Accel-Buffering', 'no')
        self.assertHeader('Cache-Control', 'no-cache')
