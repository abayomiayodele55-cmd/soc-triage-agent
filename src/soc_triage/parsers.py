"""Read log and inventory files into a Dataset.

Lines that cannot be read are reported as warnings, never dropped silently:
a gap in the logs is something an analyst needs to know about.
"""

from __future__ import annotations

import csv
import ipaddress
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from .models import Asset, Dataset, Event, Vulnerability

CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
SSHD = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d) (?P<host>\S+) "
    r"sshd(?:-session)?\[\d+\]: (?P<rest>.*)$"
)
# The username is attacker controlled and may contain " from 1.2.3.4". The greedy
# match plus the end anchor makes the real address, written last by sshd, win.
LOGIN = re.compile(
    r"^(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$"
)
SNORT = re.compile(
    r"^(?P<ts>\d\d/\d\d(?:/\d\d)?-\d\d:\d\d:\d\d(?:\.\d+)?)\s+\[\*\*\] \[[\d:]+\] (?P<msg>.*?) \[\*\*\]"
    r".*?\[Priority: (?P<priority>\d+)\] \{\S+\} (?P<src>\S+) -> (?P<dst>\S+)$"
)
CRITICALITY = {"high", "medium", "low"}


def load_dataset(folder: Path, year: int | None = None) -> Dataset:
    """Load every supported file in a folder. Files are optional; one log is required."""
    if not folder.is_dir():
        raise FileNotFoundError(f"Data folder not found: {folder}")
    year = year or datetime.now(UTC).year
    data = Dataset()
    _rows(folder / "assets.csv", data, lambda row, _: _asset(row, data))
    _rows(folder / "vulnerabilities.csv", data, lambda row, _: _vulnerability(row, data))

    hosts = {a.hostname: a.ip for a in data.assets.values()}
    _lines(folder / "auth.log", data, lambda line, eid: _auth(line, eid, year, hosts))
    _lines(folder / "snort.alert", data, lambda line, eid: _snort(line, eid, year))
    _rows(folder / "firewall.csv", data, lambda row, eid: data.events.append(_firewall(row, eid)))

    if not any(name in data.counts for name in ("auth.log", "snort.alert", "firewall.csv")):
        raise FileNotFoundError(f"No auth.log, snort.alert or firewall.csv in {folder}")
    data.events.sort(key=lambda e: (e.ts, e.id))
    return data


def _lines(path: Path, data: Dataset, parse: Callable[[str, str], Event | None]) -> None:
    if not path.exists():
        return
    data.counts[path.name] = 0
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            data.counts[path.name] += 1
            try:
                event = parse(line.rstrip("\r\n"), f"{path.name}:{number}")
            except ValueError as error:
                data.warnings.append(f"{path.name}:{number} not parsed: {error}")
            else:
                if event:
                    data.events.append(event)


def _rows(path: Path, data: Dataset, parse: Callable[[dict, str], None]) -> None:
    if not path.exists():
        return
    data.counts[path.name] = 0
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            data.counts[path.name] += 1
            try:
                parse(row, f"{path.name}:{reader.line_num}")
            except KeyError as error:
                raise ValueError(f"{path.name} is missing the column {error}") from error
            except (ValueError, TypeError, AttributeError) as error:
                data.warnings.append(f"{path.name}:{reader.line_num} not parsed: {error}")


def _utc(value: datetime) -> datetime:
    """Treat times without a zone as UTC."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _ip(value: str) -> str:
    return str(ipaddress.ip_address(value.strip()))


def _auth(line: str, eid: str, year: int, hosts: dict[str, str]) -> Event | None:
    match = SSHD.match(line)
    if not match:
        # Other services share auth.log, so only a broken sshd line is a problem.
        if " sshd" in line:
            raise ValueError("unrecognized sshd line")
        return None
    login = LOGIN.match(match["rest"])
    if not login:
        return None
    raw = match["ts"]
    ts = datetime.fromisoformat(raw) if raw[0].isdigit() else datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")
    return Event(
        id=eid,
        ts=_utc(ts),
        kind="login_ok" if login["result"] == "Accepted" else "login_failed",
        src_ip=_ip(login["ip"]),
        dst_ip=hosts.get(match["host"], match["host"]),
        dst_port=22,
        user=login["user"],
    )


def _endpoint(value: str) -> tuple[str, int]:
    """Split "ip:port". ICMP alerts have no port."""
    try:
        return _ip(value), 0
    except ValueError:
        ip, _, port = value.rpartition(":")
        return _ip(ip), int(port)


def _snort(line: str, eid: str, year: int) -> Event:
    match = SNORT.match(line)
    if not match:
        raise ValueError("unrecognized Snort fast alert")
    day, _, clock = match["ts"].partition("-")
    if day.count("/") == 1:
        day += f"/{year % 100:02d}"
    ts = datetime.strptime(f"{day} {clock.split('.')[0]}", "%m/%d/%y %H:%M:%S")
    src, _ = _endpoint(match["src"])
    dst, port = _endpoint(match["dst"])
    return Event(
        id=eid,
        ts=_utc(ts),
        kind="ids",
        src_ip=src,
        dst_ip=dst,
        dst_port=port,
        message=match["msg"],
        priority=int(match["priority"]),
        cves=tuple(sorted({c.upper() for c in CVE.findall(match["msg"])})),
    )


def _firewall(row: dict, eid: str) -> Event:
    return Event(
        id=eid,
        ts=_utc(datetime.fromisoformat(row["timestamp"])),
        kind="firewall",
        src_ip=_ip(row["src_ip"]),
        dst_ip=_ip(row["dst_ip"]),
        dst_port=int(row["dst_port"] or 0),
        action=row["action"].strip().lower(),
        bytes_out=int(row["bytes_out"] or 0),
    )


def _asset(row: dict, data: Dataset) -> None:
    level = row["criticality"].strip().lower()
    if level not in CRITICALITY:
        raise ValueError(f"criticality must be high, medium or low, not {level!r}")
    ip = _ip(row["ip"])
    data.assets[ip] = Asset(row["hostname"].strip(), ip, level, row.get("owner") or "", row.get("description") or "")


def _vulnerability(row: dict, data: Dataset) -> None:
    data.vulnerabilities.append(
        Vulnerability(
            _ip(row["ip"]), row["cve"].strip().upper(), int(row["severity"]), row["title"], row["status"].strip().lower()
        )
    )
