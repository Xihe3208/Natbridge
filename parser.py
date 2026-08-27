from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import hashlib
import re

from .model import Rule


RULE_RE = re.compile(
    r"^\s*(?P<public_ip>[^\s:]+):(?P<public_port>\d+)\s*"
    r"->\s*(?P<target_ip>[^\s:]+):(?P<target_port>\d+)\s+"
    r"protocol:(?P<protocol>[^\s]+)\s+pw:(?P<pw>[^\s]+)\s*$",
    re.IGNORECASE,
)


class ConfigError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("\n".join(errors))
        self.errors = errors


@dataclass(slots=True)
class Entry:
    raw: str | None = None
    rule: Rule | None = None


@dataclass(slots=True)
class Document:
    entries: list[Entry]

    @property
    def rules(self) -> list[Rule]:
        return [entry.rule for entry in self.entries if entry.rule is not None]

    def render(self) -> str:
        lines = [entry.rule.canonical() if entry.rule else (entry.raw or "") for entry in self.entries]
        return "\n".join(lines) + "\n"

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.render().encode()).hexdigest()

    def append_rule(self, rule: Rule) -> None:
        if self.entries and (self.entries[-1].raw or "").strip():
            self.entries.append(Entry(raw=""))
        self.entries.append(Entry(rule=rule.without_line_number()))

    def replace_rule(self, index: int, rule: Rule) -> None:
        matching = [i for i, entry in enumerate(self.entries) if entry.rule is not None]
        self.entries[matching[index]].rule = rule.without_line_number()

    def delete_rule(self, index: int) -> None:
        matching = [i for i, entry in enumerate(self.entries) if entry.rule is not None]
        del self.entries[matching[index]]


def parse_text(text: str) -> Document:
    entries: list[Entry] = []
    errors: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            entries.append(Entry(raw=line))
            continue
        match = RULE_RE.fullmatch(line)
        if not match:
            errors.append(f"line {number}: invalid rule syntax")
            continue
        values = match.groupdict()
        try:
            public_port = int(values["public_port"])
            target_port = int(values["target_port"])
        except ValueError:
            errors.append(f"line {number}: invalid port")
            continue
        entries.append(
            Entry(
                rule=Rule(
                    public_ip=values["public_ip"],
                    public_port=public_port,
                    target_ip=values["target_ip"],
                    target_port=target_port,
                    protocol=values["protocol"].lower(),
                    password=values["pw"].lower() == "y",
                    line_number=number,
                )
            )
        )
        if values["pw"].lower() not in {"y", "n"}:
            errors.append(f"line {number}: pw must be y or n")
    if errors:
        raise ConfigError(errors)
    return Document(entries)


def parse_file(path: Path) -> Document:
    try:
        return parse_text(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise ConfigError([f"configuration not found: {path}"]) from error
