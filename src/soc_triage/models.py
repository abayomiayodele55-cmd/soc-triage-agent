"""Data structures shared by every stage."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Event:
    """One log line. The id is "file:line", so evidence traces back to the source."""

    id: str
    ts: datetime
    kind: str  # login_failed, login_ok, ids, firewall
    src_ip: str
    dst_ip: str = ""
    dst_port: int = 0
    user: str = ""
    action: str = ""
    bytes_out: int = 0
    message: str = ""
    priority: int = 0
    cves: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        data = {"id": self.id, "time": self.ts.isoformat(), "kind": self.kind}
        for name in ("src_ip", "dst_ip", "dst_port", "user", "action", "bytes_out", "message"):
            if value := getattr(self, name):
                data[name] = value
        if self.cves:
            data["cves"] = list(self.cves)
        return data


@dataclass(frozen=True)
class Asset:
    hostname: str
    ip: str
    criticality: str  # high, medium, low
    owner: str = ""
    description: str = ""


@dataclass(frozen=True)
class Vulnerability:
    ip: str
    cve: str
    severity: int
    title: str
    status: str


@dataclass
class Dataset:
    events: list[Event] = field(default_factory=list)
    assets: dict[str, Asset] = field(default_factory=dict)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def is_internal(self, ip: str) -> bool:
        return ip in self.assets or is_private(ip)


@dataclass
class Detection:
    rule: str
    actor: str
    targets: list[str]
    evidence: list[Event]
    summary: str

    @property
    def first(self) -> datetime:
        return self.evidence[0].ts

    @property
    def last(self) -> datetime:
        return self.evidence[-1].ts


@dataclass
class Assessment:
    verdict: str
    confidence: str
    summary: str
    evidence: list[str]
    actions: list[str]
    open_questions: list[str] = field(default_factory=list)
    method: str = "playbook"  # playbook or agent
    review_flags: list[str] = field(default_factory=list)


@dataclass
class Case:
    id: str
    detections: list[Detection]
    probability: str
    impact: str
    priority: str
    reasons: list[str]
    assets: list[str]
    assessment: Assessment | None = None

    @property
    def evidence(self) -> list[Event]:
        unique = {e.id: e for d in self.detections for e in d.evidence}
        return sorted(unique.values(), key=lambda e: (e.ts, e.id))

    @property
    def rules(self) -> list[str]:
        return list(dict.fromkeys(d.rule for d in self.detections))


# Checked explicitly: Python's is_private also covers the documentation ranges
# (such as 203.0.113.0/24) that the sample data uses for outside addresses.
PRIVATE_NETWORKS = [
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")
]


def is_private(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in PRIVATE_NETWORKS if network.version == address.version)
