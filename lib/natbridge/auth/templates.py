"""Loading and narrowly rendering the independently stored login page."""

from __future__ import annotations

from html import escape
from pathlib import Path

from .config import AuthConfig


STATIC_CONTENT_TYPES = {
    "login.css": "text/css; charset=utf-8",
    "login.js": "application/javascript; charset=utf-8",
}


class LoginTemplates:
    def __init__(self, config: AuthConfig) -> None:
        self.config = config
        self.template_dir: Path = config.template_dir

    def render_login(self, error: str = "") -> bytes:
        template = (self.template_dir / "login.html").read_text(encoding="utf-8")
        message = f'<p class="error">{escape(error)}</p>' if error else ""
        card_class = "card error-state" if error else "card"
        return (
            template.replace("__CARD_CLASS__", card_class)
            .replace("__ERROR_MESSAGE__", message)
            .replace("__LOGIN_PATH__", self.config.login_path)
            .replace("__STATIC_PREFIX__", self.config.static_prefix)
        ).encode("utf-8")

    def read_static(self, filename: str) -> tuple[str, bytes] | None:
        content_type = STATIC_CONTENT_TYPES.get(filename)
        if content_type is None:
            return None
        return content_type, (self.template_dir / filename).read_bytes()
