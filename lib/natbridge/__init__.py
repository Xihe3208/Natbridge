"""Configuration-driven NAT management for the gateway."""

from .model import Rule
from .parser import ConfigError, Document, parse_file, parse_text

__all__ = ["ConfigError", "Document", "Rule", "parse_file", "parse_text"]
