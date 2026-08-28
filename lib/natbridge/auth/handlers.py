"""HTTP endpoints for authentication, login UI assets, and the upstream proxy."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
import http.client
import socket
import threading
from urllib.parse import parse_qs

from .auth import Authenticator, LoginAttemptResult
from .config import GatewayConfig
from .proxy import (
    STREAM_CHUNK_SIZE,
    UpstreamResponse,
    header_items_without_hop_by_hop,
    is_websocket_upgrade,
    open_upstream,
    relay_http_body,
    shutdown_write,
    socket_reader,
    watch_client_disconnect,
)
from .templates import LoginTemplates


def create_handler(config: GatewayConfig, auth: Authenticator, templates: LoginTemplates) -> type[BaseHTTPRequestHandler]:
    class GatewayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = config.server_version

        def log_message(self, format_string: str, *args: object) -> None:
            print(f"{self.client_address[0]} - {format_string % args}", flush=True)

        def parse_request(self) -> bool:
            if not super().parse_request():
                return False
            try:
                self._request_framing()
            except ValueError as error:
                # A framing error must not be allowed to reach authentication,
                # any endpoint handler, or the upstream connection.  The
                # request body is intentionally left unread because the
                # connection is terminated after this error response.
                self.close_connection = True
                try:
                    self.send_error(HTTPStatus.BAD_REQUEST, str(error))
                except OSError:
                    pass
                return False
            return True

        def __getattr__(self, name: str):
            """Route otherwise-unknown HTTP methods through the gateway.

            BaseHTTPRequestHandler dispatches requests by looking up
            ``do_<METHOD>`` and emits 501 when that attribute is missing.
            Returning the common handler for that lookup keeps the gateway
            independent of a fixed method allow-list while preserving the
            standard request parser and lifecycle.
            """
            if name.startswith("do_") and len(name) > len("do_"):
                return self._handle_request
            raise AttributeError(name)

        def do_GET(self) -> None:
            if self._serve_static():
                return
            self._handle_request()

        def do_HEAD(self) -> None:
            if self._serve_static(head_only=True):
                return
            self._handle_request()

        def do_POST(self) -> None:
            if self.path == config.login_path:
                self._login()
                return
            self._handle_request()

        def do_PUT(self) -> None:
            self._handle_request()

        def do_DELETE(self) -> None:
            self._handle_request()

        def do_PATCH(self) -> None:
            self._handle_request()

        def do_CONNECT(self) -> None:
            self._handle_request()

        def _serve_static(self, head_only: bool = False) -> bool:
            if not self.path.startswith(config.static_prefix):
                return False
            filename = self.path.removeprefix(config.static_prefix)
            static = templates.read_static(filename)
            if static is None:
                self.send_error(HTTPStatus.NOT_FOUND)
                return True
            content_type, body = static
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
            return True

        def _login(self) -> None:
            client_ip = self.client_address[0]
            content_length, chunked = self._request_framing()
            if content_length is not None and content_length > config.max_login_body_size:
                self.close_connection = True
                self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            try:
                if chunked:
                    chunks: list[bytes] = []
                    body_size = 0
                    for chunk in self._iter_chunked_body():
                        body_size += len(chunk)
                        if body_size > config.max_login_body_size:
                            self.close_connection = True
                            self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                            return
                        chunks.append(chunk)
                    body = b"".join(chunks)
                else:
                    body = self.rfile.read(content_length or 0)
            except ValueError as error:
                self.close_connection = True
                self.send_error(HTTPStatus.BAD_REQUEST, str(error))
                return
            except ConnectionResetError:
                self.close_connection = True
                return
            form = body.decode("utf-8", "replace")
            password = parse_qs(form, keep_blank_values=True).get("password", [""])[0]
            result = auth.authenticate_password(client_ip, password)
            if result is LoginAttemptResult.RATE_LIMITED:
                self.send_error(HTTPStatus.TOO_MANY_REQUESTS, "Too many password attempts; try again later")
                return
            if result is LoginAttemptResult.INVALID_PASSWORD:
                self._show_login("访问密码错误")
                return

            cookie_value = auth.issue_cookie_value(client_ip)
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header(
                "Set-Cookie",
                f"{config.cookie_name}={cookie_value}; Max-Age={config.cookie_lifetime}; Path=/; HttpOnly; SameSite=Lax",
            )
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _show_login(self, error: str = "") -> None:
            body = templates.render_login(error)
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _handle_request(self) -> None:
            if not auth.is_authenticated(self.headers.get("Cookie"), self.client_address[0]):
                self._show_login()
                return
            if self.command == "CONNECT":
                self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "CONNECT is not supported")
                return
            self._proxy()

        def _proxy(self) -> None:
            self._response_started = False
            upstream: UpstreamResponse | None = None
            try:
                body = self._request_body()
                upstream = open_upstream(
                    config, self.command, self.path, body, self.headers, self.client_address[0]
                )
                if (
                    is_websocket_upgrade(self.headers)
                    and upstream.response.status == HTTPStatus.SWITCHING_PROTOCOLS
                ):
                    self._proxy_websocket(upstream)
                else:
                    self._proxy_http(upstream)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                # The peer cancelled a download or tunnel. There is no useful
                # response to send and this is a normal streaming lifecycle.
                return
            except (socket.timeout, TimeoutError) as error:
                self._proxy_failure(error, timeout=True)
            except ValueError as error:
                if not self._response_started:
                    try:
                        self.send_error(HTTPStatus.BAD_REQUEST, str(error))
                    except OSError:
                        pass
                return
            except (OSError, http.client.HTTPException) as error:
                self._proxy_failure(error, timeout=False)
            finally:
                if upstream is not None:
                    upstream.close()

        def _request_body(self):
            content_length, chunked = self._request_framing()
            if chunked:
                return self._iter_chunked_body()
            if content_length:
                return self._iter_fixed_body(content_length)
            return None

        def _request_framing(self) -> tuple[int | None, bool]:
            content_length_values = self.headers.get_all("Content-Length") or []
            if len(content_length_values) > 1:
                raise ValueError("multiple Content-Length headers are not allowed")

            content_length: int | None = None
            if content_length_values:
                value = content_length_values[0].strip()
                if not value or any(character < "0" or character > "9" for character in value):
                    raise ValueError("invalid Content-Length")
                try:
                    content_length = int(value)
                except ValueError as error:
                    raise ValueError("invalid Content-Length") from error

            transfer_encoding_values = self.headers.get_all("Transfer-Encoding") or []
            if len(transfer_encoding_values) > 1:
                raise ValueError("multiple Transfer-Encoding headers are not allowed")
            chunked = False
            if transfer_encoding_values:
                # Only one field with exactly one, supported coding is safe to
                # decode.  In particular, do not accept a list that happens
                # to contain chunked in one position.
                chunked = transfer_encoding_values[0].strip().lower() == "chunked"
                if not chunked:
                    raise ValueError("unsupported Transfer-Encoding")

            if content_length is not None and transfer_encoding_values:
                raise ValueError("ambiguous request framing")
            return content_length, chunked

        def _iter_fixed_body(self, length: int):
            remaining = length
            while remaining:
                chunk = self.rfile.read(min(STREAM_CHUNK_SIZE, remaining))
                if not chunk:
                    raise ConnectionResetError("client closed request before Content-Length was satisfied")
                remaining -= len(chunk)
                yield chunk

        def _iter_chunked_body(self):
            while True:
                line = self.rfile.readline(STREAM_CHUNK_SIZE + 1)
                if not line or len(line) > STREAM_CHUNK_SIZE or not line.endswith(b"\r\n"):
                    raise ValueError("invalid chunked request framing")
                try:
                    size = int(line[:-2].split(b";", 1)[0].strip(), 16)
                except ValueError as error:
                    raise ValueError("invalid chunk size") from error
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(STREAM_CHUNK_SIZE + 1)
                        if not trailer or len(trailer) > STREAM_CHUNK_SIZE:
                            raise ValueError("invalid chunked request trailer")
                        if trailer == b"\r\n":
                            return
                        if not trailer.endswith(b"\r\n") or b":" not in trailer:
                            raise ValueError("invalid chunked request trailer")
                remaining = size
                while remaining:
                    chunk = self.rfile.read(min(STREAM_CHUNK_SIZE, remaining))
                    if not chunk:
                        raise ConnectionResetError("client closed chunked request early")
                    remaining -= len(chunk)
                    yield chunk
                if self.rfile.read(2) != b"\r\n":
                    raise ValueError("invalid chunk terminator")

        def _proxy_http(self, upstream: UpstreamResponse) -> None:
            response = upstream.response
            status = response.status
            response_headers = response.getheaders()
            no_body = (
                self.command == "HEAD"
                or status == HTTPStatus.NO_CONTENT
                or status == HTTPStatus.NOT_MODIFIED
                or 100 <= status < 200
            )
            original_lengths = [
                value for key, value in response_headers if key.lower() == "content-length"
            ]
            expected_length = response.length if not no_body else None
            can_stream_body = not no_body
            use_chunked = can_stream_body and expected_length is None
            headers = [
                (key, value)
                for key, value in header_items_without_hop_by_hop(response_headers)
                if key.lower() not in {"content-length", "transfer-encoding"}
            ]
            if can_stream_body:
                if expected_length is not None:
                    headers.append(("Content-Length", str(expected_length)))
                else:
                    headers.append(("Transfer-Encoding", "chunked"))
            elif self.command == "HEAD" or status == HTTPStatus.NOT_MODIFIED:
                headers.extend(("Content-Length", value) for value in original_lengths)

            self._response_started = True
            self.send_response(status, response.reason)
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            self.wfile.flush()
            if can_stream_body:
                client_stop = threading.Event()
                client_monitor = threading.Thread(
                    target=watch_client_disconnect,
                    args=(self.connection, client_stop, upstream.abort),
                    daemon=True,
                )
                client_monitor.start()
                try:
                    relay_http_body(
                        response,
                        self.wfile,
                        chunked=use_chunked,
                        expected_length=expected_length,
                    )
                finally:
                    client_stop.set()
                    client_monitor.join(timeout=1)

        def _proxy_websocket(self, upstream: UpstreamResponse) -> None:
            response = upstream.response
            response_headers = header_items_without_hop_by_hop(
                response.getheaders(), websocket_handshake=True
            )
            self._response_started = True
            self.send_response(response.status, response.reason)
            for key, value in response_headers:
                self.send_header(key, value)
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True

            upstream_socket = upstream.connection.sock
            upstream_reader = response.fp
            if upstream_socket is None or upstream_reader is None:
                raise OSError("upstream WebSocket socket is unavailable")
            upstream_socket.settimeout(None)
            self.connection.settimeout(None)
            errors: list[Exception] = []
            fatal = threading.Event()

            def client_to_upstream() -> None:
                try:
                    while not fatal.is_set():
                        data = socket_reader(self.rfile)
                        if not data:
                            shutdown_write(upstream_socket)
                            return
                        upstream_socket.sendall(data)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError) as error:
                    if not fatal.is_set():
                        errors.append(error)
                        fatal.set()
                        self.connection.close()
                        upstream_socket.close()

            def upstream_to_client() -> None:
                try:
                    while not fatal.is_set():
                        data = socket_reader(upstream_reader)
                        if not data:
                            shutdown_write(self.connection)
                            return
                        self.wfile.write(data)
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError) as error:
                    if not fatal.is_set():
                        errors.append(error)
                        fatal.set()
                        self.connection.close()
                        upstream_socket.close()

            to_upstream = threading.Thread(target=client_to_upstream, daemon=True)
            to_client = threading.Thread(target=upstream_to_client, daemon=True)
            to_upstream.start()
            to_client.start()
            to_upstream.join()
            to_client.join()

        def _proxy_failure(self, error: Exception, *, timeout: bool) -> None:
            if self._response_started:
                # The downstream framing is incomplete after a mid-stream
                # failure; do not leave a persistent client connection waiting
                # for another request behind a truncated response.
                self.close_connection = True
                if not isinstance(error, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
                    self.log_message("proxy stream ended: %s", error)
                return
            status = HTTPStatus.GATEWAY_TIMEOUT if timeout else HTTPStatus.BAD_GATEWAY
            try:
                self.send_error(status, "Private service is unavailable")
            except OSError:
                pass

    return GatewayHandler
