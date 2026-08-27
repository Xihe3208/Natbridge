"""Password validation, signed cookies, and per-client login rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from enum import Enum
from http.cookies import SimpleCookie

from .config import AuthConfig


class LoginAttemptResult(Enum):
    SUCCESS = "success"
    INVALID_PASSWORD = "invalid-password"
    RATE_LIMITED = "rate-limited"


class Authenticator:
    def __init__(self, config: AuthConfig) -> None:
        self.config = config
        self.secret = self._load_secret()
        self.attempts: dict[str, list[float]] = {}
        self.attempts_lock = threading.Lock()

    def _load_secret(self) -> bytes:
        try:
            with self.config.secret_path.open("rb") as secret_file:
                secret = secret_file.read().strip()
            if secret:
                return secret
        except FileNotFoundError:
            if os.environ.get("NATBRIDGE_SECRET_PATH") or os.environ.get("CREDENTIALS_DIRECTORY"):
                raise RuntimeError(f"authentication secret is unavailable: {self.config.secret_path}")

        self.config.secret_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        secret = secrets.token_bytes(32)
        file_descriptor = os.open(
            self.config.secret_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        with os.fdopen(file_descriptor, "wb") as secret_file:
            secret_file.write(secret)
        return secret

    @staticmethod
    def expected_password() -> str:
        now = datetime.now(timezone.utc).astimezone(timezone(timedelta(hours=8)))
        return f"{int(now.strftime('%H%M')) + 5:04d}"

    def _sign(self, expires_at: int, client_ip: str) -> str:
        value = f"{expires_at}:{client_ip}".encode()
        return hmac.new(self.secret, value, hashlib.sha256).hexdigest()

    def is_authenticated(self, cookie_header: str | None, client_ip: str) -> bool:
        if not cookie_header:
            return False
        cookies = SimpleCookie()
        try:
            cookies.load(cookie_header)
            raw_value = cookies[self.config.cookie_name].value
            expires_at_text, signature = raw_value.split(".", 1)
            expires_at = int(expires_at_text)
        except (KeyError, ValueError):
            return False
        return expires_at >= int(time.time()) and hmac.compare_digest(
            signature, self._sign(expires_at, client_ip)
        )

    def issue_cookie_value(self, client_ip: str) -> str:
        expires_at = int(time.time()) + self.config.cookie_lifetime
        return f"{expires_at}.{self._sign(expires_at, client_ip)}"

    def authenticate_password(self, client_ip: str, password: str) -> LoginAttemptResult:
        """Validate one password attempt and update failure state atomically.

        The rate-limit decision and password result must share one lock. If
        they were separate, concurrent requests could all pass the limit
        check before recording their failures. Only an invalid password is
        recorded; a successful login clears the client's old failures.
        """

        now = time.time()
        with self.attempts_lock:
            attempts = [
                attempt
                for attempt in self.attempts.get(client_ip, [])
                if now - attempt < self.config.attempt_window
            ]
            if len(attempts) >= self.config.max_attempts:
                self.attempts[client_ip] = attempts
                return LoginAttemptResult.RATE_LIMITED
            if not hmac.compare_digest(password, self.expected_password()):
                attempts.append(now)
                self.attempts[client_ip] = attempts
                return LoginAttemptResult.INVALID_PASSWORD
            self.attempts.pop(client_ip, None)
            return LoginAttemptResult.SUCCESS
