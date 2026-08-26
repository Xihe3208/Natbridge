"""HTTP endpoints for authentication, login UI assets, and the upstream proxy."""

from __future__ import annotations

import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs

from .auth import Authenticator
from .config import GatewayConfig
from .proxy import HOP_BY_HOP_HEADERS, forward_request
from .templates import LoginTemplates


LOGIN_PATH = "/__nofrp0_auth/login"
STATIC_PREFIX = "/__nofrp0_auth/static/"


def create_handler(config: GatewayConfig, auth: Authenticator, templates: LoginTemplates) -> type[BaseHTTPRequestHandler]:
    class GatewayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "NoFRP0AuthGateway/1.0"

        def log_message(self, format_string: str, *args: object) -> None:
            print(f"{self.client_address[0]} - {format_string % args}", flush=True)

        def do_GET(self) -> None:
            if self._serve_static():
                return
            self._handle_request()

        def do_HEAD(self) -> None:
            if self._serve_static(head_only=True):
                return
            self._handle_request()

        def do_POST(self) -> None:
            if self.path == LOGIN_PATH:
                self._login()
                return
            self._handle_request()

        def do_PUT(self) -> None:
            self._handle_request()

        def do_DELETE(self) -> None:
            self._handle_request()

        def do_PATCH(self) -> None:
            self._handle_request()

        def _serve_static(self, head_only: bool = False) -> bool:
            if not self.path.startswith(STATIC_PREFIX):
                return False
            filename = self.path.removeprefix(STATIC_PREFIX)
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
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
                return
            if content_length < 0 or content_length > config.max_login_body_size:
                self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            form = self.rfile.read(content_length).decode("utf-8", "replace")
            password = parse_qs(form, keep_blank_values=True).get("password", [""])[0]
            if not auth.may_attempt(client_ip):
                self.send_error(HTTPStatus.TOO_MANY_REQUESTS, "Too many password attempts; try again later")
                return
            if not hmac.compare_digest(password, auth.expected_password()):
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
            self._proxy()

        def _proxy(self) -> None:
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
                return
            body = self.rfile.read(content_length) if content_length else None
            try:
                status, reason, response_headers, response_body = forward_request(
                    config, self.command, self.path, body, self.headers, self.client_address[0]
                )
            except OSError:
                self.send_error(HTTPStatus.BAD_GATEWAY, "Private service is unavailable")
                return
            self.send_response(status, reason)
            for key, value in response_headers:
                if key.lower() not in HOP_BY_HOP_HEADERS | {"content-length"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(response_body)

    return GatewayHandler
