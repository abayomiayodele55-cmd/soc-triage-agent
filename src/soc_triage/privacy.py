"""Replace private values with placeholders before anything leaves the machine."""

from __future__ import annotations

import re
from typing import Any

from .models import Dataset

# Fields holding our own identifiers and fixed terms, which must stay intact.
KEEP = {"id", "evidence", "rule", "kind", "time", "cve", "cves", "criticality", "priority", "status"}


class Pseudonymizer:
    """Swaps usernames, hostnames, asset owners and internal addresses for tokens.

    External addresses are kept because they are the indicators being investigated.
    """

    def __init__(self, data: Dataset, enabled: bool = True):
        self._tokens: dict[str, str] = {}
        if enabled:
            ips = {ip for e in data.events for ip in (e.src_ip, e.dst_ip) if data.is_internal(ip)}
            self._add("IP", ips | set(data.assets) | {v.ip for v in data.vulnerabilities})
            unlisted = {e.dst_ip for e in data.events if e.kind.startswith("login")} - set(self._tokens)
            self._add("HOST", {a.hostname for a in data.assets.values()} | unlisted)
            self._add("OWNER", {a.owner for a in data.assets.values()})
            self._add("USER", {e.user for e in data.events})
        self._values = {token: value for value, token in self._tokens.items()}
        ordered = sorted(self._tokens, key=len, reverse=True)
        self._pattern = re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, ordered)) + r")(?!\w)") if ordered else None

    def _add(self, label: str, values: set[str]) -> None:
        for value in sorted(v for v in values if v and v not in self._tokens):
            self._tokens[value] = f"{label}_{sum(t.startswith(label + '_') for t in self._tokens.values()) + 1}"

    def mask(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: v if k in KEEP else self.mask(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.mask(v) for v in value]
        if isinstance(value, str) and self._pattern:
            if value in self._tokens:
                return self._tokens[value]
            return self._pattern.sub(lambda m: self._tokens[m[0]], value)
        return value

    def unmask(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: self.unmask(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.unmask(v) for v in value]
        if isinstance(value, str):
            return re.sub(r"\b(?:IP|HOST|OWNER|USER)_\d+\b", lambda m: self._values.get(m[0], m[0]), value)
        return value
