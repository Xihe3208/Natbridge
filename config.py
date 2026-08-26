"""Configuration for the NoFRP0 authenticated HTTP gateway."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class GatewayConfig:
    listen_address: str = "8.138.210.123"
    listen_port: int = 20000
    upstream_host: str = "192.168.1.100"
    upstream_port: int = 80
    cookie_name: str = "NoFRP0Access"
    cookie_lifetime: int = 300
    max_attempts: int = 5
    attempt_window: int = 300
    secret_path: Path = Path("/var/lib/nofrp0-auth-gateway/secret")
    template_dir: Path = Path(__file__).with_name("templates")
    upstream_timeout: int = 15
    max_login_body_size: int = 1024


CONFIG = GatewayConfig()
