"""Authenticated HTTP forwarding to the private upstream service."""

from __future__ import annotations

import http.client
from collections.abc import Mapping

from .config import GatewayConfig


HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


def forward_request(
    config: GatewayConfig,
    method: str,
    path: str,
    body: bytes | None,
    headers: Mapping[str, str],
    client_ip: str,
) -> tuple[int, str, list[tuple[str, str]], bytes]:
    upstream_headers = {
        key: value
        for key, value in headers.items()
        if key.lower() not in HOP_BY_HOP_HEADERS
    }
    upstream_headers["Host"] = f"{config.upstream_host}:{config.upstream_port}"
    upstream_headers["X-Forwarded-For"] = client_ip
    upstream_headers["X-Forwarded-Proto"] = "http"

    connection = http.client.HTTPConnection(
        config.upstream_host, config.upstream_port, timeout=config.upstream_timeout
    )
    try:
        connection.request(method, path, body=body, headers=upstream_headers)
        response = connection.getresponse()
        return response.status, response.reason, response.getheaders(), response.read()
    finally:
        connection.close()
