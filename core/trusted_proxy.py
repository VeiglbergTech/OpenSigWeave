"""Keep the public Host from proxies explicitly trusted by Uvicorn."""
from __future__ import annotations

from urllib.parse import urlsplit

from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware


def _valid_authority(value: str) -> bool:
    if not value or "," in value or any(char.isspace() for char in value):
        return False
    try:
        parsed = urlsplit("//" + value)
        return bool(
            parsed.hostname
            and parsed.username is None
            and parsed.password is None
            and not parsed.path
            and not parsed.query
            and not parsed.fragment
            and not parsed.netloc.endswith(":")
            and (parsed.port is None or 1 <= parsed.port <= 65535)
        )
    except ValueError:
        return False


class TrustedProxyHeadersMiddleware(ProxyHeadersMiddleware):
    """Apply Uvicorn's proxy handling and retain its trusted public authority.

    Newer HTTPS reverse proxies can send the upstream authority as ``Host``
    while preserving the browser authority in ``X-Forwarded-Host``. Capture
    and normalize that header only when the immediate peer is trusted, before
    Uvicorn rewrites the client address. The normal Host allowlist still checks
    the normalized public authority inside the application.
    """

    async def __call__(self, scope, receive, send):
        if scope["type"] in {"http", "websocket"}:
            client = scope.get("client")
            if client and client[0] in self.trusted_hosts:
                forwarded_hosts = [
                    value.decode("latin1").strip()
                    for name, value in scope.get("headers", [])
                    if name.lower() == b"x-forwarded-host"
                ]
                if forwarded_hosts:
                    forwarded_host = forwarded_hosts[0] if len(forwarded_hosts) == 1 else ""
                    state = scope.get("state")
                    state = dict(state) if isinstance(state, dict) else {}
                    state["trusted_forwarded_host"] = forwarded_host if _valid_authority(forwarded_host) else ""
                    state["upstream_host"] = next(
                        (value.decode("latin1") for name, value in scope.get("headers", [])
                         if name.lower() == b"host"),
                        "",
                    )
                    scope = dict(scope)
                    scope["state"] = state
                    if state["trusted_forwarded_host"]:
                        public_host = state["trusted_forwarded_host"].encode("latin1")
                        scope["headers"] = [
                            (name, value) for name, value in scope.get("headers", [])
                            if name.lower() != b"host"
                        ] + [(b"host", public_host)]
        return await super().__call__(scope, receive, send)
