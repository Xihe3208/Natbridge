"""Authenticated HTTP forwarding to the private upstream service.

The gateway deliberately keeps the upstream response open. The handler
consumes it with bounded reads so large responses never become one in-memory
``bytes`` object.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
import http.client
import select
import socket
import threading

from .config import GatewayConfig


STREAM_CHUNK_SIZE = 64 * 1024

# Header names listed by a Connection field are added dynamically by
# hop_by_hop_headers().
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


def _connection_tokens(headers: Mapping[str, str]) -> set[str]:
    tokens: set[str] = set()
    for key, value in headers.items():
        if key.lower() == "connection":
            tokens.update(
                token.strip().lower()
                for token in value.split(",")
                if token.strip()
            )
    return tokens


def hop_by_hop_headers(headers: Mapping[str, str], *, include_host: bool = False) -> set[str]:
    excluded = set(HOP_BY_HOP_HEADERS)
    excluded.update(_connection_tokens(headers))
    if include_host:
        excluded.add("host")
    return excluded


def is_websocket_upgrade(headers: Mapping[str, str]) -> bool:
    return (
        "upgrade" in _connection_tokens(headers)
        and headers.get("Upgrade", "").strip().lower() == "websocket"
    )


def without_cookie(cookie_header: str | None, cookie_name: str) -> str | None:
    """Remove one exact cookie from a Cookie header.

    Cookie names are matched exactly, while surrounding whitespace is
    normalized when the remaining cookie pairs are joined.  Returning None
    for an empty result lets callers omit the header entirely.
    """

    if cookie_header is None:
        return None

    remaining: list[str] = []
    for pair in cookie_header.split(";"):
        name, separator, _value = pair.partition("=")
        if separator and name.strip() == cookie_name:
            continue
        if pair.strip():
            remaining.append(pair.strip())
    return "; ".join(remaining) or None


RequestBody = bytes | bytearray | Iterable[bytes] | None


@dataclass(slots=True)
class UpstreamResponse:
    connection: http.client.HTTPConnection
    response: http.client.HTTPResponse

    def _socket(self) -> socket.socket | None:
        response_socket = self.connection.sock
        if response_socket is None and self.response.fp is not None:
            raw_socket = getattr(getattr(self.response.fp, "raw", None), "_sock", None)
            if isinstance(raw_socket, socket.socket):
                response_socket = raw_socket
        return response_socket

    def abort(self) -> None:
        """Interrupt an in-progress read without racing response.close()."""

        response_socket = self._socket()
        if response_socket is not None:
            try:
                response_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self) -> None:
        # Shutdown first so a blocking response read is interrupted before the
        # file wrapper is closed by this request thread.
        self.abort()
        self.response.close()
        self.connection.close()


def open_upstream(
    config: GatewayConfig,
    method: str,
    path: str,
    body: RequestBody,
    headers: Mapping[str, str],
    client_ip: str,
) -> UpstreamResponse:
    """Send a request and return its still-open upstream response."""

    websocket_handshake = is_websocket_upgrade(headers)
    excluded = hop_by_hop_headers(headers)
    if websocket_handshake:
        # A WebSocket handshake is the one intentional exception: these two
        # fields must reach the upstream before the connection becomes a raw
        # tunnel. Connection-listed extension fields remain excluded.
        excluded.difference_update({"connection", "upgrade"})
    upstream_headers = {
        key: value
        for key, value in headers.items()
        if key.lower() not in excluded
    }
    original_host = next(
        (value for key, value in headers.items() if key.lower() == "host"),
        None,
    )
    for key in [key for key in upstream_headers if key.lower() == "host"]:
        del upstream_headers[key]
    if original_host is not None:
        upstream_headers["Host"] = original_host
    for key in [key for key in upstream_headers if key.lower() == "cookie"]:
        cookie = without_cookie(upstream_headers[key], config.cookie_name)
        if cookie is None:
            del upstream_headers[key]
        else:
            upstream_headers[key] = cookie

    for name in ("X-Forwarded-Host", "X-Forwarded-For", "X-Forwarded-Proto"):
        for key in [key for key in upstream_headers if key.lower() == name.lower()]:
            del upstream_headers[key]
    if original_host is not None:
        upstream_headers["X-Forwarded-Host"] = original_host
    upstream_headers["X-Forwarded-For"] = client_ip
    upstream_headers["X-Forwarded-Proto"] = "http"

    connection = http.client.HTTPConnection(
        config.upstream_host, config.upstream_port, timeout=config.connect_timeout
    )
    try:
        encode_chunked = body is not None and not isinstance(body, (bytes, bytearray))
        connection.request(
            method,
            path,
            body=body,
            headers=upstream_headers,
            encode_chunked=encode_chunked,
        )
        response = connection.getresponse()
        # HTTPConnection keeps its initial timeout on the socket.  Change it
        # only after the response headers have arrived so a streaming body is
        # not accidentally governed by the connect timeout.
        response_socket = connection.sock
        if response_socket is None and response.fp is not None:
            raw_socket = getattr(getattr(response.fp, "raw", None), "_sock", None)
            if isinstance(raw_socket, socket.socket):
                response_socket = raw_socket
        if response_socket is not None:
            response_socket.settimeout(config.read_timeout)
        return UpstreamResponse(connection, response)
    except BaseException:
        connection.close()
        raise


# Retain the old import name while callers migrate to the open-response API.
forward_request = open_upstream


def response_hop_by_hop_headers(
    headers: Mapping[str, str], *, websocket_handshake: bool = False
) -> set[str]:
    excluded = hop_by_hop_headers(headers)
    if websocket_handshake:
        # These two fields are required to cross the proxy for a 101 response.
        excluded.difference_update({"connection", "upgrade"})
    return excluded


def header_items_without_hop_by_hop(
    headers: list[tuple[str, str]], *, websocket_handshake: bool = False
) -> list[tuple[str, str]]:
    excluded = set(HOP_BY_HOP_HEADERS)
    for key, value in headers:
        if key.lower() == "connection":
            excluded.update(
                token.strip().lower()
                for token in value.split(",")
                if token.strip()
            )
    if websocket_handshake:
        excluded.difference_update({"connection", "upgrade"})
    return [(key, value) for key, value in headers if key.lower() not in excluded]


def _read1(reader: object, size: int = STREAM_CHUNK_SIZE) -> bytes:
    read1 = getattr(reader, "read1", None)
    if read1 is not None:
        return read1(size)
    return getattr(reader, "read")(size)


def relay_http_body(
    response: http.client.HTTPResponse,
    writer: object,
    *,
    chunked: bool,
    expected_length: int | None = None,
) -> None:
    """Relay a response body with bounded reads and downstream framing."""

    remaining = expected_length
    while True:
        chunk = _read1(response)
        if not chunk:
            break
        if remaining is not None:
            remaining -= len(chunk)
            if remaining < 0:
                raise http.client.IncompleteRead(b"", expected_length)
        if chunked:
            writer.write(f"{len(chunk):X}\r\n".encode("ascii"))
            writer.write(chunk)
            writer.write(b"\r\n")
        else:
            writer.write(chunk)
        writer.flush()
    if remaining not in (None, 0):
        raise http.client.IncompleteRead(b"", expected_length)
    if chunked:
        writer.write(b"0\r\n\r\n")
        writer.flush()


def socket_reader(socket_file: object) -> bytes:
    """Read one promptly available bounded block from a socket file."""

    return _read1(socket_file)


def watch_client_disconnect(
    client_socket: socket.socket,
    stop_event: threading.Event,
    on_disconnect: Callable[[], None],
) -> None:
    """Interrupt a silent upstream read when the downstream client is gone."""

    while not stop_event.wait(0.1):
        try:
            readable, _, _ = select.select([client_socket], [], [], 0.1)
        except (OSError, ValueError):
            if not stop_event.is_set():
                on_disconnect()
            return
        if not readable:
            continue
        try:
            data = client_socket.recv(1, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            continue
        except OSError:
            if not stop_event.is_set():
                on_disconnect()
            return
        if not data:
            if not stop_event.is_set():
                on_disconnect()
            return


def shutdown_write(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass
