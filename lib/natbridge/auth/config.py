"""Configuration for the NATBridge authenticated HTTP gateway."""

import configparser
from dataclasses import dataclass
import os
from pathlib import Path

from natbridge.model import expand_rule
from natbridge.system import ipv4_interfaces


DEFAULT_CONFIG_PATH = Path("/etc/natbridge/natbridge.conf")
DEFAULT_SECRET_PATH = Path("/var/lib/natbridge/auth/secret")


def default_secret_path() -> Path:
    explicit_path = os.environ.get("NATBRIDGE_SECRET_PATH")
    if explicit_path:
        return Path(explicit_path)
    credentials_directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if credentials_directory:
        return Path(credentials_directory) / "auth-secret"
    return DEFAULT_SECRET_PATH


@dataclass(frozen=True)
class AuthConfig:
    cookie_name: str
    login_path: str
    static_prefix: str
    server_version: str
    cookie_lifetime: int = 300
    max_attempts: int = 5
    attempt_window: int = 300
    secret_path: Path = Path("/var/lib/natbridge/auth/secret")
    template_dir: Path = Path("/opt/natbridge/web")
    upstream_timeout: int = 15
    max_login_body_size: int = 1024


@dataclass(frozen=True)
class GatewayConfig(AuthConfig):
    listen_address: str = ""
    listen_port: int = 0
    upstream_host: str = ""
    upstream_port: int = 0


def load_auth_config(path: Path | None = None) -> AuthConfig:
    config_path = path or Path(os.environ.get("NATBRIDGE_CONFIG", DEFAULT_CONFIG_PATH))
    parser = configparser.ConfigParser()
    if not parser.read(config_path, encoding="utf-8"):
        raise RuntimeError(f"cannot read NATBridge configuration: {config_path}")
    section = parser["auth"]
    return AuthConfig(
        cookie_name=section["cookie_name"],
        login_path=section["login_path"],
        static_prefix=section["static_prefix"],
        server_version=section["server_version"],
        cookie_lifetime=section.getint("cookie_lifetime", fallback=300),
        max_attempts=section.getint("max_attempts", fallback=5),
        attempt_window=section.getint("attempt_window", fallback=300),
        secret_path=default_secret_path(),
        upstream_timeout=section.getint("upstream_timeout", fallback=15),
        max_login_body_size=section.getint("max_login_body_size", fallback=1024),
    )


AUTH_CONFIG = load_auth_config()


def load_gateway_configs(path: Path) -> list[GatewayConfig]:
    from natbridge.parser import parse_file

    document = parse_file(path)
    addresses = ipv4_interfaces()
    return [
        GatewayConfig(
            **AUTH_CONFIG.__dict__,
            listen_address=rule.public_ip,
            listen_port=rule.public_port,
            upstream_host=rule.target_ip,
            upstream_port=rule.target_port,
        )
        for configured in document.rules
        for rule in expand_rule(configured, addresses)
        if rule.password
    ]
