from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib


@dataclass(frozen=True, slots=True)
class Rule:
    public_ip: str
    public_port: int
    target_ip: str
    target_port: int
    protocol: str
    password: bool
    line_number: int | None = None

    @property
    def key(self) -> tuple[str, str, int]:
        return self.public_ip, self.protocol, self.public_port

    @property
    def key_text(self) -> str:
        return f"{self.public_ip}:{self.public_port}/{self.protocol}"

    @property
    def rule_id(self) -> str:
        return hashlib.sha256(self.canonical().encode()).hexdigest()[:12]

    def canonical(self) -> str:
        pw = "y" if self.password else "n"
        return (
            f"{self.public_ip}:{self.public_port} -> "
            f"{self.target_ip}:{self.target_port} protocol:{self.protocol} pw:{pw}"
        )

    def without_line_number(self) -> "Rule":
        return replace(self, line_number=None)
