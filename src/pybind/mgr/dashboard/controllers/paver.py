# -*- coding: utf-8 -*-
import json
import logging
from typing import Iterator, Union

import cherrypy

from ..services.auth import JwtManager
from ..services.paver import WHOAMI_PATH, PaverService, PaverProxyResponse
from . import BaseController, Proxy, Router

logger = logging.getLogger(__name__)


def _relay(resp: PaverProxyResponse) -> Union[bytes, Iterator[bytes]]:
    """Copy a Paver proxy response onto the CherryPy response and return its body."""
    cherrypy.response.status = resp.status
    cherrypy.response.headers['Content-Type'] = resp.content_type
    if resp.streaming:
        cherrypy.response.stream = True
        # Stop browsers caching, and nginx (e.g. cephadm mgmt-gateway) buffering, SSE.
        cherrypy.response.headers['Cache-Control'] = 'no-cache'
        cherrypy.response.headers['X-Accel-Buffering'] = 'no'
    return resp.body


def _json(payload: dict) -> bytes:
    cherrypy.response.headers['Content-Type'] = 'application/json'
    return json.dumps(payload).encode('utf-8')


# These are not REST resources and not part of the public REST API: the URL
# prefix is fixed by the Paver bundle (its publicPath is /cai/assets/), and
# they relay arbitrary methods, bodies and SSE streams. Hence Router +
# BaseController + Proxy() (as HomeController does) rather than APIRouter /
# RESTController, which would also add them to the OpenAPI spec.
# A valid Dashboard session is required for both.

@Router('/cai/assets')
class PaverAssets(BaseController):
    """
    Proxy for Paver's static asset bundles (JS chunks, CSS files).

    The MFE manifest sets publicPath to /cai/assets/, so the Module Federation
    runtime resolves every chunk URL to /cai/assets/static/{js,css}/<hash>.*
    on the Dashboard origin. They are forwarded verbatim to PAVER_URL.
    """

    # Disable the global json_in so the raw request body is not consumed.
    _cp_config = {'tools.json_in.on': False}

    @Proxy()
    def __call__(self, path, **params):  # pylint: disable=arguments-differ
        url = PaverService.assets_url(path, cherrypy.request.query_string)
        return _relay(PaverService.forward(
            url, cherrypy.request.method.upper(), None, cherrypy.request.headers))


@Router('/cai/api')
class PaverApi(BaseController):
    """
    Reverse-proxy for the Paver API.

    Routing:
      /cai/api/whoami                   -> local stub (Paver has no whoami endpoint)
      /cai/api/account/coe/v2/accounts  -> local stub (empty list; IBM Cloud concept)
      /cai/api/paver/v1/<rest>          -> <PAVER_URL>/paver/api/v1/<rest>  (MFE default prefix)
      /cai/api/maclean/v1/<rest>        -> <PAVER_URL>/paver/api/v1/<rest>  (legacy prefix)
      /cai/api/<anything else>          -> <PAVER_URL>/cai/api/<path>
    Proxied requests carry the RFC 8693-exchanged Bearer token.
    """

    _cp_config = {'tools.json_in.on': False}

    @Proxy()
    def __call__(self, path, **params):  # pylint: disable=arguments-differ
        method = cherrypy.request.method.upper()
        username = JwtManager.get_username()
        if username is None:
            # Not expected after authentication, but never forward anonymously.
            raise cherrypy.HTTPError(401, 'Unauthenticated')

        # Answered locally, so they work even before Paver is configured.
        if path == WHOAMI_PATH:
            return _json(PaverService.whoami_payload(username))
        if PaverService.is_accounts_path(path):
            return _json(PaverService.accounts_payload())

        body = cherrypy.request.body.read() if method in ('POST', 'PUT', 'PATCH') else None
        url = PaverService.api_url(path, cherrypy.request.query_string)
        bearer = PaverService.get_bearer_token(
            username, JwtManager.get_token(cherrypy.request))

        resp = PaverService.forward(url, method, body, cherrypy.request.headers,
                                    bearer_token=bearer)
        # A 401 means the cached token expired or was revoked: force a re-exchange.
        if resp.status == 401:
            PaverService.invalidate_token(username)
        return _relay(resp)
