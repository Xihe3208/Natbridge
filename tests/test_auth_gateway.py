from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
from pathlib import Path
import select
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from natbridge.auth.auth import Authenticator, LoginAttemptResult
from natbridge.auth.config import AuthConfig, GatewayConfig
from natbridge.auth.handlers import create_handler
from natbridge.auth.proxy import STREAM_CHUNK_SIZE, relay_http_body, without_cookie


class QuietHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False


class AlwaysAuthenticated:
    def is_authenticated(self, _cookie: str | None, _client_ip: str) -> bool:
        return True


class NeverAuthenticated:
    def __init__(self) -> None:
        self.calls: list[tuple[str | None, str]] = []

    def is_authenticated(self, cookie: str | None, client_ip: str) -> bool:
        self.calls.append((cookie, client_ip))
        return False


class NoopTemplates:
    def render_login(self, _error: str = "") -> bytes:
        return b"login"


class LoginTemplatesStub:
    def render_login(self, error: str = "") -> bytes:
        return error.encode("utf-8")


def raw_response(port: int, request: bytes) -> bytes:
    client = socket.create_connection(("127.0.0.1", port), timeout=3)
    client.settimeout(3)
    try:
        client.sendall(request)
        data = bytearray()
        while True:
            chunk = client.recv(4096)
            if not chunk:
                return bytes(data)
            data.extend(chunk)
    finally:
        client.close()


class AuthenticatorTests(unittest.TestCase):
    @staticmethod
    def make_config(secret_path: Path, *, max_attempts: int = 5) -> AuthConfig:
        return AuthConfig(
            cookie_name="NATBridgeAccess",
            login_path="/auth/login",
            static_prefix="/auth/static/",
            server_version="NATBridgeAuthGateway/test",
            max_attempts=max_attempts,
            attempt_window=300,
            secret_path=secret_path,
        )

    def test_successful_passwords_do_not_consume_failure_quota(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            Authenticator, "expected_password", return_value="2468"
        ):
            auth = Authenticator(self.make_config(Path(temporary) / "secret"))
            results = [auth.authenticate_password("192.0.2.10", "2468") for _ in range(6)]

        self.assertEqual(results, [LoginAttemptResult.SUCCESS] * 6)

    def test_failed_passwords_reach_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            Authenticator, "expected_password", return_value="2468"
        ):
            auth = Authenticator(self.make_config(Path(temporary) / "secret"))
            results = [auth.authenticate_password("192.0.2.10", "wrong") for _ in range(6)]

        self.assertEqual(results[:5], [LoginAttemptResult.INVALID_PASSWORD] * 5)
        self.assertEqual(results[5], LoginAttemptResult.RATE_LIMITED)

    def test_success_clears_failures_and_ips_are_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            Authenticator, "expected_password", return_value="2468"
        ):
            auth = Authenticator(self.make_config(Path(temporary) / "secret"))
            for _ in range(4):
                self.assertIs(
                    auth.authenticate_password("192.0.2.10", "wrong"),
                    LoginAttemptResult.INVALID_PASSWORD,
                )
            self.assertIs(
                auth.authenticate_password("192.0.2.10", "2468"),
                LoginAttemptResult.SUCCESS,
            )
            for _ in range(5):
                self.assertIs(
                    auth.authenticate_password("192.0.2.10", "wrong"),
                    LoginAttemptResult.INVALID_PASSWORD,
                )
            self.assertIs(
                auth.authenticate_password("192.0.2.10", "wrong"),
                LoginAttemptResult.RATE_LIMITED,
            )

            for _ in range(5):
                self.assertIs(
                    auth.authenticate_password("192.0.2.20", "wrong"),
                    LoginAttemptResult.INVALID_PASSWORD,
                )
            self.assertIs(
                auth.authenticate_password("192.0.2.20", "wrong"),
                LoginAttemptResult.RATE_LIMITED,
            )


class LoginIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.server: QuietHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def tearDown(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=3)
        self.temporary.cleanup()

    def start_server(self) -> int:
        config = GatewayConfig(
            cookie_name="NATBridgeAccess",
            login_path="/auth/login",
            static_prefix="/auth/static/",
            server_version="NATBridgeAuthGateway/test",
            max_attempts=5,
            attempt_window=300,
            secret_path=Path(self.temporary.name) / "secret",
            listen_address="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=1,
        )
        auth = Authenticator(config)
        handler = create_handler(config, auth, LoginTemplatesStub())
        self.server = QuietHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.server.server_port

    @staticmethod
    def login(port: int, password: str) -> int:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            connection.request("POST", "/auth/login", body=f"password={password}")
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def test_successful_logins_do_not_return_too_many_requests(self) -> None:
        with patch.object(Authenticator, "expected_password", return_value="2468"):
            port = self.start_server()
            statuses = [self.login(port, "2468") for _ in range(6)]

        self.assertEqual(statuses, [HTTPStatus.SEE_OTHER] * 6)

    def test_failed_logins_return_too_many_requests_after_threshold(self) -> None:
        with patch.object(Authenticator, "expected_password", return_value="2468"):
            port = self.start_server()
            statuses = [self.login(port, "wrong") for _ in range(6)]

        self.assertEqual(statuses[:5], [HTTPStatus.UNAUTHORIZED] * 5)
        self.assertEqual(statuses[5], HTTPStatus.TOO_MANY_REQUESTS)

    def test_invalid_framing_is_rejected_before_login_processing(self) -> None:
        port = self.start_server()
        response = raw_response(
            port,
            b"POST /auth/login HTTP/1.1\r\n"
            b"Host: gateway\r\n"
            b"Content-Length: 1\r\n"
            b"Content-Length: 1\r\n\r\n"
            b"x",
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 400"), response)
        self.assertIn(b"Connection: close\r\n", response)


class GatewayIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.upstream: socketserver.BaseServer | None = None
        self.gateway: QuietHTTPServer | None = None
        self.threads: list[threading.Thread] = []

    def tearDown(self) -> None:
        for server in (self.gateway, self.upstream):
            if server is not None:
                server.shutdown()
                server.server_close()
        for thread in self.threads:
            thread.join(timeout=3)

    def start_upstream(self, handler: type[BaseHTTPRequestHandler]) -> int:
        self.upstream = QuietHTTPServer(("127.0.0.1", 0), handler)
        self.start_server(self.upstream)
        return self.upstream.server_port

    def start_gateway(
        self,
        upstream_port: int,
        auth: object | None = None,
        *,
        connect_timeout: float = 5,
        read_timeout: float | None = None,
    ) -> int:
        config = GatewayConfig(
            cookie_name="NATBridgeAccess",
            login_path="/auth/login",
            static_prefix="/auth/static/",
            server_version="NATBridgeAuthGateway/test",
            # Use the legacy constructor field here to keep that API covered.
            upstream_timeout=connect_timeout,
            upstream_read_timeout=read_timeout,
            listen_address="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=upstream_port,
        )
        handler = create_handler(
            config, auth if auth is not None else AlwaysAuthenticated(), NoopTemplates()
        )
        self.gateway = QuietHTTPServer(("127.0.0.1", 0), handler)
        self.start_server(self.gateway)
        return self.gateway.server_port

    def start_server(self, server: socketserver.BaseServer) -> None:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.threads.append(thread)

    def gateway_request(
        self,
        port: int,
        path: str = "/",
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        connection.request("GET", path, headers=headers or {})
        return connection, connection.getresponse()

    def test_invalid_request_framing_is_rejected_before_upstream_for_all_methods(self) -> None:
        upstream_touched = threading.Event()

        class UpstreamProbe(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                upstream_touched.set()
                self.request.settimeout(1)
                try:
                    self.request.recv(4096)
                except OSError:
                    pass

        self.upstream = socketserver.ThreadingTCPServer(("127.0.0.1", 0), UpstreamProbe)
        self.upstream.daemon_threads = True
        self.start_server(self.upstream)
        gateway_port = self.start_gateway(self.upstream.server_address[1])
        requests = (
            (
                "GET",
                "/private",
                b"Content-Length: 4\r\nContent-Length: 4\r\n\r\nbody",
            ),
            (
                "POST",
                "/submit",
                b"Content-Length: 4\r\nContent-Length: 5\r\n\r\nbody",
            ),
            (
                "OPTIONS",
                "/private",
                b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nx",
            ),
            (
                "PROPFIND",
                "/dav/item",
                b"Transfer-Encoding: gzip, chunked\r\n\r\n",
            ),
            (
                "MKCOL",
                "/dav/new",
                b"Transfer-Encoding: chunked, gzip\r\n\r\n",
            ),
            (
                "COPY",
                "/dav/source",
                b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            ),
            (
                "MOVE",
                "/dav/source",
                b"Transfer-Encoding: chunked, chunked\r\n\r\n",
            ),
        )
        for method, path, headers_and_body in requests:
            with self.subTest(method=method):
                response = raw_response(
                    gateway_port,
                    f"{method} {path} HTTP/1.1\r\nHost: gateway\r\n".encode()
                    + headers_and_body,
                )
                self.assertTrue(response.startswith(b"HTTP/1.1 400"), response)
                self.assertIn(b"Connection: close\r\n", response)
                self.assertFalse(upstream_touched.wait(0.2), "upstream received a rejected request")

    def test_range_response_is_relayed_with_correct_framing(self) -> None:
        payload = bytes(range(256)) * 32

        class RangeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                start, end = (int(item) for item in self.headers["Range"][6:].split("-") if item)
                selected = payload[start : end + 1]
                self.send_response(HTTPStatus.PARTIAL_CONTENT)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(selected)))
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("ETag", '"range-test"')
                self.end_headers()
                self.wfile.write(selected)

        upstream_port = self.start_upstream(RangeHandler)
        gateway_port = self.start_gateway(upstream_port)
        for start, end in ((0, 127), (819, 1023)):
            with self.subTest(start=start, end=end):
                connection, response = self.gateway_request(
                    gateway_port,
                    "/video",
                    headers={"Range": f"bytes={start}-{end}"},
                )
                self.assertEqual(response.status, HTTPStatus.PARTIAL_CONTENT)
                self.assertEqual(response.getheader("Content-Range"), f"bytes {start}-{end}/{len(payload)}")
                self.assertEqual(response.getheader("Accept-Ranges"), "bytes")
                self.assertEqual(response.read(), payload[start : end + 1])
                connection.close()

    def test_natbridge_cookie_is_removed_but_other_cookies_are_forwarded(self) -> None:
        received_cookies: list[str | None] = []

        class CookieHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                received_cookies.append(self.headers.get("Cookie"))
                body = b"accepted"
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream_port = self.start_upstream(CookieHandler)
        gateway_port = self.start_gateway(upstream_port)
        cases = (
            ("Cookie", "NATBridgeAccess=auth; session=one; theme=dark", "session=one; theme=dark"),
            ("Cookie", "session=two; NATBridgeAccess=auth; theme=dark", "session=two; theme=dark"),
            ("Cookie", "session=three; theme=dark; NATBridgeAccess=auth", "session=three; theme=dark"),
            ("Cookie", "session=four;NATBridgeAccess=auth;  theme=dark", "session=four; theme=dark"),
            ("Cookie", "NATBridgeAccess=auth", None),
            ("Cookie", "NATBridgeAccessToken=keep; session=five", "NATBridgeAccessToken=keep; session=five"),
            ("cookie", "NATBridgeAccess=auth; session=six", "session=six"),
        )
        for header_name, cookie_header, expected in cases:
            with self.subTest(cookie_header=cookie_header):
                connection, response = self.gateway_request(
                    gateway_port, headers={header_name: cookie_header}
                )
                self.assertEqual(response.status, HTTPStatus.OK)
                self.assertEqual(response.read(), b"accepted")
                connection.close()

        self.assertEqual(received_cookies, [expected for _name, _cookie, expected in cases])

    def test_without_cookie_keeps_cookie_values_and_matches_exact_name(self) -> None:
        self.assertEqual(
            without_cookie(" session=one ; NATBridgeAccess=auth ; theme=dark ", "NATBridgeAccess"),
            "session=one; theme=dark",
        )
        self.assertEqual(
            without_cookie("NATBridgeAccessToken=keep; session=two", "NATBridgeAccess"),
            "NATBridgeAccessToken=keep; session=two",
        )
        self.assertIsNone(without_cookie(" NATBridgeAccess=auth ", "NATBridgeAccess"))

    def test_sse_first_event_arrives_before_upstream_finishes(self) -> None:
        first = b"data: first\n\n"
        rest = b"data: second\n\ndata: third\n\n"
        first_sent = threading.Event()
        release = threading.Event()

        class SSEHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(first)
                self.wfile.flush()
                first_sent.set()
                release.wait(3)
                self.wfile.write(rest)
                self.wfile.flush()

        upstream_port = self.start_upstream(SSEHandler)
        gateway_port = self.start_gateway(upstream_port)
        connection, response = self.gateway_request(gateway_port, "/events")
        self.assertTrue(first_sent.wait(1), "upstream did not reach its first event")
        connection.sock.settimeout(1)  # type: ignore[union-attr]
        self.assertEqual(response.read1(len(first)), first)
        self.assertFalse(release.is_set(), "upstream finished before the first event was received")
        release.set()
        self.assertEqual(response.read(), rest)
        connection.close()

    def test_sse_idle_gap_does_not_use_connect_timeout(self) -> None:
        first = b"data: first\n\n"
        second = b"data: after-idle-gap\n\n"
        first_sent = threading.Event()
        release = threading.Event()

        class IdleSSEHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(first)
                self.wfile.flush()
                first_sent.set()
                release.wait(3)
                self.wfile.write(second)
                self.wfile.flush()

        upstream_port = self.start_upstream(IdleSSEHandler)
        # The old implementation would apply this 0.2 second timeout to the
        # body read. The response read timeout is disabled by default.
        gateway_port = self.start_gateway(upstream_port, connect_timeout=0.2, read_timeout=0)
        connection, response = self.gateway_request(gateway_port, "/events")
        try:
            self.assertTrue(first_sent.wait(1), "upstream did not reach its first event")
            self.assertEqual(response.read1(len(first)), first)
            time.sleep(0.5)
            self.assertFalse(release.is_set())
            release.set()
            self.assertEqual(response.read(), second)
        finally:
            connection.close()

    def test_client_disconnect_closes_silent_upstream_stream(self) -> None:
        upstream_closed = threading.Event()

        class SilentHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                while True:
                    try:
                        readable, _, _ = select.select([self.connection], [], [], 0.1)
                        if readable and not self.connection.recv(1, socket.MSG_PEEK):
                            upstream_closed.set()
                            return
                    except OSError:
                        upstream_closed.set()
                        return

        upstream_port = self.start_upstream(SilentHandler)
        gateway_port = self.start_gateway(upstream_port)
        client = socket.create_connection(("127.0.0.1", gateway_port), timeout=3)
        client.sendall(b"GET /events HTTP/1.1\r\nHost: gateway\r\n\r\n")
        try:
            self.read_until_socket(client, b"\r\n\r\n")
        finally:
            client.close()
        self.assertTrue(upstream_closed.wait(2), "silent upstream connection was not released")

    def test_upstream_connection_failure_still_times_out(self) -> None:
        class HangingUpstream(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.recv(4096)
                time.sleep(1)

        self.upstream = socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0), HangingUpstream
        )
        self.upstream.daemon_threads = True
        self.start_server(self.upstream)
        upstream_port = self.upstream.server_address[1]
        gateway_port = self.start_gateway(upstream_port, connect_timeout=0.2)
        started = time.monotonic()
        connection, response = self.gateway_request(gateway_port)
        try:
            self.assertEqual(response.status, HTTPStatus.GATEWAY_TIMEOUT)
            response.read()
        finally:
            connection.close()
        self.assertLess(time.monotonic() - started, 2)

    def test_dynamic_connection_tokens_are_not_forwarded(self) -> None:
        class HeaderHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Connection", "close, X-Upstream-Only")
                self.send_header("X-Upstream-Only", "must-not-cross")
                self.send_header("X-End-To-End", "keep")
                self.end_headers()
                self.wfile.write(b"body")
                self.close_connection = True

        upstream_port = self.start_upstream(HeaderHandler)
        gateway_port = self.start_gateway(upstream_port)
        connection, response = self.gateway_request(gateway_port)
        self.assertEqual(response.getheader("X-End-To-End"), "keep")
        self.assertIsNone(response.getheader("X-Upstream-Only"))
        self.assertEqual(response.getheader("Transfer-Encoding"), "chunked")
        self.assertEqual(response.read(), b"body")
        connection.close()

    def test_dynamic_request_connection_tokens_are_not_forwarded(self) -> None:
        test_case = self

        class RequestHeaderHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                test_case.assertIsNone(self.headers.get("X-Upstream-Only"))
                length = int(self.headers["Content-Length"])
                test_case.assertEqual(self.rfile.read(length), b"request body")
                body = b"accepted"
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream_port = self.start_upstream(RequestHeaderHandler)
        gateway_port = self.start_gateway(upstream_port)
        connection = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=3)
        connection.request(
            "POST",
            "/submit",
            body=b"request body",
            headers={"Connection": "X-Upstream-Only", "X-Upstream-Only": "must-not-cross"},
        )
        response = connection.getresponse()
        self.assertEqual(response.status, HTTPStatus.OK)
        self.assertEqual(response.read(), b"accepted")
        connection.close()

    def test_forwarding_preserves_original_host_and_sets_forwarded_headers(self) -> None:
        received: list[dict[str, str | None]] = []

        class HeaderHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                received.append(
                    {
                        "host": self.headers.get("Host"),
                        "forwarded_host": self.headers.get("X-Forwarded-Host"),
                        "forwarded_for": self.headers.get("X-Forwarded-For"),
                        "forwarded_proto": self.headers.get("X-Forwarded-Proto"),
                    }
                )
                body = b"accepted"
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream_port = self.start_upstream(HeaderHandler)
        gateway_port = self.start_gateway(upstream_port)
        connection = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=3)
        connection.request(
            "GET",
            "/headers",
            headers={
                "Host": "web.example:8443",
                "X-Forwarded-Host": "spoofed.example",
                "X-Forwarded-For": "spoofed-client",
                "X-Forwarded-Proto": "https",
            },
        )
        response = connection.getresponse()
        self.assertEqual(response.status, HTTPStatus.OK)
        self.assertEqual(response.read(), b"accepted")
        connection.close()
        self.assertEqual(
            received,
            [
                {
                    "host": "web.example:8443",
                    "forwarded_host": "web.example:8443",
                    "forwarded_for": "127.0.0.1",
                    "forwarded_proto": "http",
                }
            ],
        )

    def test_known_and_extended_methods_are_forwarded_unchanged(self) -> None:
        received: list[dict[str, object]] = []

        class MethodHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def _capture(self) -> None:
                content_length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(content_length) if content_length else b""
                received.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "body": body,
                        "content_type": self.headers.get("Content-Type"),
                        "depth": self.headers.get("Depth"),
                        "destination": self.headers.get("Destination"),
                        "test_header": self.headers.get("X-Test-Header"),
                        "origin": self.headers.get("Origin"),
                        "access_request_method": self.headers.get("Access-Control-Request-Method"),
                        "access_request_headers": self.headers.get("Access-Control-Request-Headers"),
                    }
                )
                response_body = f"{self.command}:ok".encode()
                status = HTTPStatus.NO_CONTENT if self.command == "OPTIONS" else HTTPStatus.OK
                self.send_response(status)
                self.send_header("Content-Length", str(len(response_body)))
                if self.command == "OPTIONS":
                    self.send_header("Access-Control-Allow-Origin", "https://client.example")
                    self.send_header("Access-Control-Allow-Methods", "POST, PUT, PATCH")
                    self.send_header("Access-Control-Allow-Headers", "X-Test-Header, Content-Type")
                self.end_headers()
                if self.command != "HEAD" and status != HTTPStatus.NO_CONTENT:
                    self.wfile.write(response_body)

            def do_GET(self) -> None:
                self._capture()

            def do_HEAD(self) -> None:
                self._capture()

            def do_POST(self) -> None:
                self._capture()

            def do_OPTIONS(self) -> None:
                self._capture()

            def do_PROPFIND(self) -> None:
                self._capture()

            def do_MKCOL(self) -> None:
                self._capture()

            def do_COPY(self) -> None:
                self._capture()

            def do_MOVE(self) -> None:
                self._capture()

        upstream_port = self.start_upstream(MethodHandler)
        gateway_port = self.start_gateway(upstream_port)
        requests = [
            ("GET", "/get", None, {}),
            ("HEAD", "/head", None, {}),
            ("POST", "/post", b"post body", {"Content-Type": "text/plain", "X-Test-Header": "post-value"}),
            (
                "OPTIONS",
                "/api",
                None,
                {
                    "Origin": "https://client.example",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "X-Test-Header, Content-Type",
                },
            ),
            ("PROPFIND", "/dav/item", b"<propfind />", {"Content-Type": "application/xml", "Depth": "1"}),
            ("MKCOL", "/dav/new", None, {}),
            ("COPY", "/dav/source", None, {"Destination": "/dav/destination"}),
            ("MOVE", "/dav/source", None, {"Destination": "/dav/destination"}),
        ]
        for method, path, body, headers in requests:
            with self.subTest(method=method):
                connection = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=3)
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                self.assertEqual(response.status, HTTPStatus.NO_CONTENT if method == "OPTIONS" else HTTPStatus.OK)
                if method == "OPTIONS":
                    self.assertEqual(response.getheader("Access-Control-Allow-Origin"), "https://client.example")
                    self.assertEqual(response.getheader("Access-Control-Allow-Methods"), "POST, PUT, PATCH")
                    self.assertEqual(response.getheader("Access-Control-Allow-Headers"), "X-Test-Header, Content-Type")
                expected_body = b"" if method in {"HEAD", "OPTIONS"} else f"{method}:ok".encode()
                self.assertEqual(response.read(), expected_body)
                connection.close()

        self.assertEqual([request["method"] for request in received], [request[0] for request in requests])
        self.assertEqual(received[2]["body"], b"post body")
        self.assertEqual(received[4]["body"], b"<propfind />")
        self.assertEqual(received[4]["depth"], "1")
        self.assertEqual(received[6]["destination"], "/dav/destination")
        self.assertEqual(received[3]["origin"], "https://client.example")
        self.assertEqual(received[3]["access_request_method"], "POST")
        self.assertEqual(received[3]["access_request_headers"], "X-Test-Header, Content-Type")

    def test_unknown_method_still_requires_authentication(self) -> None:
        upstream_received = threading.Event()

        class OptionsHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_OPTIONS(self) -> None:
                upstream_received.set()
                self.send_response(HTTPStatus.NO_CONTENT)
                self.end_headers()

        authenticator = NeverAuthenticated()
        upstream_port = self.start_upstream(OptionsHandler)
        gateway_port = self.start_gateway(upstream_port, authenticator)
        connection = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=3)
        connection.request("OPTIONS", "/private", headers={"Origin": "https://client.example"})
        response = connection.getresponse()
        self.assertEqual(response.status, HTTPStatus.UNAUTHORIZED)
        self.assertEqual(response.read(), b"login")
        self.assertEqual(len(authenticator.calls), 1)
        self.assertFalse(upstream_received.is_set())
        connection.close()

    def test_connect_is_rejected_after_authentication_without_upstream_tunnel(self) -> None:
        upstream_received = threading.Event()

        class ConnectHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_CONNECT(self) -> None:
                upstream_received.set()
                self.send_response(HTTPStatus.OK)
                self.end_headers()

        upstream_port = self.start_upstream(ConnectHandler)
        gateway_port = self.start_gateway(upstream_port)
        connection = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=3)
        connection.request("CONNECT", "private.example:443")
        response = connection.getresponse()
        self.assertEqual(response.status, HTTPStatus.METHOD_NOT_ALLOWED)
        response.read()
        self.assertFalse(upstream_received.is_set())
        connection.close()

    def test_chunked_upstream_is_decoded_and_reframed(self) -> None:
        class ChunkedHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for chunk in (b"first", b"second"):
                    self.wfile.write(f"{len(chunk):X}\r\n".encode("ascii"))
                    self.wfile.write(chunk)
                    self.wfile.write(b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

        upstream_port = self.start_upstream(ChunkedHandler)
        gateway_port = self.start_gateway(upstream_port)
        connection, response = self.gateway_request(gateway_port)
        self.assertEqual(response.getheader("Transfer-Encoding"), "chunked")
        self.assertIsNone(response.getheader("Content-Length"))
        self.assertEqual(response.read(), b"firstsecond")
        connection.close()

    def test_head_and_no_body_statuses_keep_http_framing(self) -> None:
        class NoBodyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", "11")
                self.end_headers()

            def do_GET(self) -> None:
                status = HTTPStatus.NO_CONTENT if self.path == "/204" else HTTPStatus.NOT_MODIFIED
                self.send_response(status)
                self.send_header("Content-Length", "11")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()

        upstream_port = self.start_upstream(NoBodyHandler)
        gateway_port = self.start_gateway(upstream_port)
        for method, path, expected_length in (("HEAD", "/", "11"), ("GET", "/204", None), ("GET", "/304", "11")):
            with self.subTest(method=method, path=path):
                connection = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=3)
                connection.request(method, path)
                response = connection.getresponse()
                self.assertEqual(response.status, HTTPStatus.OK if method == "HEAD" else (HTTPStatus.NO_CONTENT if path == "/204" else HTTPStatus.NOT_MODIFIED))
                self.assertEqual(response.getheader("Content-Length"), expected_length)
                self.assertIsNone(response.getheader("Transfer-Encoding"))
                self.assertEqual(response.read(), b"")
                connection.close()

    def test_upstream_disconnect_after_headers_does_not_create_second_response(self) -> None:
        class TruncatedHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.write(b"partial")
                self.wfile.flush()
                self.close_connection = True
                self.request.shutdown(socket.SHUT_RDWR)
                self.request.close()

        upstream_port = self.start_upstream(TruncatedHandler)
        gateway_port = self.start_gateway(upstream_port)
        connection, response = self.gateway_request(gateway_port)
        self.assertEqual(response.status, HTTPStatus.OK)
        with self.assertRaises(http.client.IncompleteRead) as raised:
            response.read()
        self.assertEqual(raised.exception.partial, b"partial")
        connection.close()

    def test_client_disconnect_does_not_poison_gateway(self) -> None:
        class SlowHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/small":
                    body = b"still healthy"
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", str(STREAM_CHUNK_SIZE * 16))
                self.end_headers()
                try:
                    for _ in range(16):
                        self.wfile.write(b"x" * STREAM_CHUNK_SIZE)
                        self.wfile.flush()
                        threading.Event().wait(0.01)
                except OSError:
                    pass
                self.close_connection = True

        upstream_port = self.start_upstream(SlowHandler)
        gateway_port = self.start_gateway(upstream_port)
        client = socket.create_connection(("127.0.0.1", gateway_port), timeout=3)
        client.sendall(b"GET /slow HTTP/1.1\r\nHost: gateway\r\n\r\n")
        self.read_until_socket(client, b"\r\n\r\n")
        client.close()
        time_to_recover = 0.2
        threading.Event().wait(time_to_recover)
        connection, response = self.gateway_request(gateway_port, "/small")
        self.assertEqual(response.status, HTTPStatus.OK)
        self.assertEqual(response.read(), b"still healthy")
        connection.close()

    def test_relay_uses_bounded_reads(self) -> None:
        class FakeResponse:
            def __init__(self) -> None:
                self.remaining = STREAM_CHUNK_SIZE * 2 + 7
                self.max_size = 0

            def read1(self, size: int) -> bytes:
                self.max_size = max(self.max_size, size)
                if not self.remaining:
                    return b""
                amount = min(size, self.remaining)
                self.remaining -= amount
                return b"x" * amount

        class FakeWriter:
            def __init__(self) -> None:
                self.data = bytearray()

            def write(self, value: bytes) -> None:
                self.data.extend(value)

            def flush(self) -> None:
                pass

        response = FakeResponse()
        writer = FakeWriter()
        relay_http_body(response, writer, chunked=False, expected_length=STREAM_CHUNK_SIZE * 2 + 7)
        self.assertLessEqual(response.max_size, STREAM_CHUNK_SIZE)
        self.assertEqual(len(writer.data), STREAM_CHUNK_SIZE * 2 + 7)

    @staticmethod
    def read_until_socket(client: socket.socket, marker: bytes) -> bytes:
        data = bytearray()
        while marker not in data:
            data.extend(client.recv(4096))
        return bytes(data)


class WebSocketUpstream(socketserver.BaseRequestHandler):
    payload_received = threading.Event()

    def handle(self) -> None:
        request = self.request
        request.settimeout(3)
        data = b""
        while b"\r\n\r\n" not in data:
            data += request.recv(4096)
        self.assertInUpgrade(data)
        request.sendall(
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Connection: Upgrade\r\n"
            b"Upgrade: websocket\r\n"
            b"X-Upgrade-End-To-End: yes\r\n\r\n"
        )
        received = request.recv(4096)
        if received:
            type(self).payload_received.set()
            request.sendall(b"echo:" + received)

    @staticmethod
    def assertInUpgrade(data: bytes) -> None:
        if b"Upgrade: websocket" not in data or b"Connection: Upgrade" not in data:
            raise AssertionError(f"upstream did not receive WebSocket upgrade: {data!r}")


class WebSocketIntegrationTest(unittest.TestCase):
    def test_upgrade_is_a_bidirectional_raw_socket_tunnel(self) -> None:
        WebSocketUpstream.payload_received.clear()
        upstream = socketserver.ThreadingTCPServer(("127.0.0.1", 0), WebSocketUpstream)
        upstream.daemon_threads = True
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        upstream_thread.start()

        config = GatewayConfig(
            cookie_name="NATBridgeAccess",
            login_path="/auth/login",
            static_prefix="/auth/static/",
            server_version="NATBridgeAuthGateway/test",
            upstream_timeout=5,
            listen_address="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=upstream.server_address[1],
        )
        gateway = QuietHTTPServer(
            ("127.0.0.1", 0), create_handler(config, AlwaysAuthenticated(), NoopTemplates())
        )
        gateway_thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        gateway_thread.start()
        client = socket.create_connection(("127.0.0.1", gateway.server_port), timeout=3)
        try:
            client.sendall(
                b"GET /socket HTTP/1.1\r\n"
                b"Host: gateway\r\n"
                b"Connection: Upgrade\r\n"
                b"Upgrade: websocket\r\n"
                b"Sec-WebSocket-Version: 13\r\n"
                b"Sec-WebSocket-Key: dGVzdA==\r\n\r\n"
            )
            handshake = self.read_until(client, b"\r\n\r\n")
            self.assertTrue(handshake.startswith(b"HTTP/1.1 101"), handshake)
            self.assertIn(b"X-Upgrade-End-To-End: yes", handshake)
            client.sendall(b"client-to-upstream")
            self.assertEqual(self.read_exact(client, len(b"echo:client-to-upstream")), b"echo:client-to-upstream")
            self.assertTrue(WebSocketUpstream.payload_received.wait(1))
        finally:
            client.close()
            gateway.shutdown()
            gateway.server_close()
            upstream.shutdown()
            upstream.server_close()
            gateway_thread.join(timeout=3)
            upstream_thread.join(timeout=3)

    @staticmethod
    def read_until(client: socket.socket, marker: bytes) -> bytes:
        data = bytearray()
        while marker not in data:
            data.extend(client.recv(4096))
        return bytes(data)

    @staticmethod
    def read_until_socket(client: socket.socket, marker: bytes) -> bytes:
        data = bytearray()
        while marker not in data:
            data.extend(client.recv(4096))
        return bytes(data)

    @staticmethod
    def read_exact(client: socket.socket, length: int) -> bytes:
        data = bytearray()
        while len(data) < length:
            data.extend(client.recv(length - len(data)))
        return bytes(data)


if __name__ == "__main__":
    unittest.main()
