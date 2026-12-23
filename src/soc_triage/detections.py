"""Detection rules. Each one turns events into detections with their evidence."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Hashable, Iterable
from datetime import timedelta

from .models import Dataset, Detection, Event


def detect(data: Dataset, rules: dict) -> tuple[list[Detection], list[Detection]]:
    """Return (active, suppressed). Suppressed ones come from approved scanners."""
    found = [
        *_failed_logins(data, rules),
        *_login_after_failures(data, rules["login_after_failures"]),
        *_port_scan(data, rules["port_scan"]),
        *_ids(data, rules["ids_alert"]),
        *_large_outbound(data, rules["large_outbound"]),
    ]
    found.sort(key=lambda d: (d.first, d.rule, d.actor))
    approved = set(rules["network"]["authorized_scanners"])

    # Approval covers scanning only. A scanner that logs in after repeated
    # failures or sends out large volumes of data is still a real alert.
    def is_approved(d: Detection) -> bool:
        return d.actor in approved and d.rule in {"port_scan", "ids_alert", "exploit_on_vulnerable_host"}

    return [d for d in found if not is_approved(d)], [d for d in found if is_approved(d)]


def group(events: Iterable[Event], key: Callable[[Event], Hashable]) -> dict:
    groups = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return groups


def in_window(
    events: list[Event], minutes: float, threshold: float, key: Callable | None = None, weight: Callable | None = None
) -> list[Event]:
    """Slide a time window over sorted events and return those in any window that
    reaches the threshold, measured as distinct keys, total weight or a count."""
    span = timedelta(minutes=minutes)
    keep: set[int] = set()
    seen: Counter = Counter()
    total = start = marked = 0
    for end, event in enumerate(events):
        seen[key(event) if key else None] += 1
        total += weight(event) if weight else 1
        while event.ts - events[start].ts > span:
            old = key(events[start]) if key else None
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            total -= weight(events[start]) if weight else 1
            start += 1
        if (len(seen) if key else total) >= threshold:
            keep.update(range(max(start, marked), end + 1))
            marked = end + 1
    return [events[i] for i in sorted(keep)]


def _targets(events: list[Event]) -> list[str]:
    return sorted({e.dst_ip for e in events if e.dst_ip})


def _failed_logins(data: Dataset, rules: dict) -> list[Detection]:
    found = []
    failures = [e for e in data.events if e.kind == "login_failed"]
    rule = rules["brute_force"]
    for (src, _user), events in group(failures, lambda e: (e.src_ip, e.user)).items():
        if hits := in_window(events, rule["window_minutes"], rule["failures"]):
            text = f"{len(hits)} failed logins from one source against one account"
            found.append(Detection("brute_force", src, _targets(hits), hits, text))
    rule = rules["password_spray"]
    for src, events in group(failures, lambda e: e.src_ip).items():
        if hits := in_window(events, rule["window_minutes"], rule["distinct_users"], key=lambda e: e.user):
            text = f"{len({e.user for e in hits})} accounts tried by one source ({len(hits)} attempts)"
            found.append(Detection("password_spray", src, _targets(hits), hits, text))
    return found


def _login_after_failures(data: Dataset, rule: dict) -> list[Detection]:
    found = []
    logins = [e for e in data.events if e.kind in {"login_ok", "login_failed"}]
    span = timedelta(minutes=rule["window_minutes"])
    for (src, dst), events in group(logins, lambda e: (e.src_ip, e.dst_ip)).items():
        for index, event in enumerate(events):
            if event.kind != "login_ok":
                continue
            prior = [e for e in events[:index] if e.kind == "login_failed" and event.ts - e.ts <= span]
            if len(prior) >= rule["prior_failures"]:
                text = f"Login succeeded after {len(prior)} failures from the same source"
                found.append(Detection("login_after_failures", src, [dst], [*prior, event], text))
                break  # the first success is the finding; later logins are follow-up activity
    return found


def _port_scan(data: Dataset, rule: dict) -> list[Detection]:
    found = []
    for src, events in group((e for e in data.events if e.kind == "firewall"), lambda e: e.src_ip).items():
        # Browsing touches many outside sites, so only connections to internal hosts count.
        inbound = [e for e in events if data.is_internal(e.dst_ip)]
        hits = in_window(inbound, rule["window_minutes"], rule["distinct_targets"], key=lambda e: (e.dst_ip, e.dst_port))
        if hits:
            ports, hosts = len({e.dst_port for e in hits}), len({e.dst_ip for e in hits})
            text = f"{ports} ports probed on {hosts} host(s)"
            found.append(Detection("port_scan", src, _targets(hits), hits, text))
    return found


def _ids(data: Dataset, rule: dict) -> list[Detection]:
    found = []
    is_open = {(v.ip, v.cve) for v in data.vulnerabilities if v.status == "open"}
    is_fixed = {(v.ip, v.cve) for v in data.vulnerabilities if v.status == "fixed"} - is_open
    alerts = [e for e in data.events if e.kind == "ids" and 1 <= e.priority <= rule["max_priority"]]
    for (src, dst, message), events in group(alerts, lambda e: (e.src_ip, e.dst_ip, e.message)).items():
        matched = [c for c in events[0].cves if (dst, c) in is_open]
        if matched:
            text = f"Exploit attempt for {', '.join(matched)}, which is open on the target"
            found.append(Detection("exploit_on_vulnerable_host", src, [dst], events, text))
        else:
            fixed = [c for c in events[0].cves if (dst, c) in is_fixed]
            text = f"{message}. The scanner records {', '.join(fixed)} as fixed on the target" if fixed else message
            found.append(Detection("ids_alert", src, [dst], events, text))
    return found


def _large_outbound(data: Dataset, rule: dict) -> list[Detection]:
    found = []
    outbound = [
        e
        for e in data.events
        if e.kind == "firewall" and e.action == "allow" and data.is_internal(e.src_ip) and not data.is_internal(e.dst_ip)
    ]
    for (src, dst), events in group(outbound, lambda e: (e.src_ip, e.dst_ip)).items():
        hits = in_window(events, rule["window_minutes"], rule["megabytes"] * 1_000_000, weight=lambda e: e.bytes_out)
        if hits:
            size = sum(e.bytes_out for e in hits) / 1_000_000
            text = f"{size:,.0f} MB sent to one external address"
            found.append(Detection("large_outbound", src, [dst], hits, text))
    return found
