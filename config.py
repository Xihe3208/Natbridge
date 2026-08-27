"""Configuration for the NoFRP0 authenticated HTTP gateway."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AuthConfig:
    cookie_name: str = "NoFRP0Access"
    cookie_lifetime: int = 300
    max_attempts: int = 5
    attempt_window: int = 300
    secret_path: Path = Path("/var/lib/nofrp0-auth-gateway/secret")
    template_dir: Path = Path(__file__).with_name("templates")
    upstream_timeout: int = 15
    max_login_body_size: int = 1024


@dataclass(frozen=True)
class GatewayConfig(AuthConfig):
    listen_address: str = ""
    listen_port: int = 0
    upstream_host: str = ""
    upstream_port: int = 0


AUTH_CONFIG = AuthConfig()


def load_gateway_configs(path: Path) -> list[GatewayConfig]:
    from nat_forward.parser import parse_file

    document = parse_file(path)
    return [
        GatewayConfig(
            **AUTH_CONFIG.__dict__,
            listen_address=rule.public_ip,
            listen_port=rule.public_port,
            upstream_host=rule.target_ip,
            upstream_port=rule.target_port,
        )
        for rule in document.rules
        if rule.password
    ]
