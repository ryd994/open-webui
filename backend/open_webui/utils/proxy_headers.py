from __future__ import annotations

from starlette.types import Receive, Scope, Send
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware


class DirectPeerProxyHeadersMiddleware(ProxyHeadersMiddleware):
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope['type'] != 'lifespan':
            # Uvicorn otherwise replaces scope['client'] before the application can inspect the socket peer.
            scope.setdefault('extensions', {})['open_webui.direct_peer'] = scope.get('client')
        await super().__call__(scope, receive, send)


def install_direct_peer_proxy_headers_middleware() -> None:
    import uvicorn.config

    if not issubclass(uvicorn.config.ProxyHeadersMiddleware, DirectPeerProxyHeadersMiddleware):
        uvicorn.config.ProxyHeadersMiddleware = DirectPeerProxyHeadersMiddleware
