"""Write the Markdown and JSON reports."""

from __future__ import annotations

import re
from collections import Counter

from .cases import PRIORITY_MEANING
from .models import Case, Dataset, Detection, Event

TIMELINE_ROWS = 12


def code(value: object) -> str:
    """Show an untrusted value as inert text: log fields must not inject Markdown or HTML."""
    text = re.sub(r"[\x00-\x1f\x7f`|]", "?", str(value))
    return f"`{text[:120]}`"


def prose(value: str) -> str:
    """Escape free text that may repeat log content."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", value)
    return re.sub(r"([\\`*_\[\]<>|!#])", r"\\\1", text)


def _host(ip: str, data: Dataset) -> str:
    asset = data.assets.get(ip)
    return f"{code(ip)} ({prose(asset.hostname)})" if asset else code(ip)


def _describe(e: Event) -> str:
    if e.kind == "login_failed":
        return f"Failed login as {code(e.user)}"
    if e.kind == "login_ok":
        return f"**Successful login** as {code(e.user)}"
    if e.kind == "ids":
        return f"IDS alert: {code(e.message)}"
    size = f", {e.bytes_out / 1e6:,.0f} MB" if e.bytes_out >= 1e6 else ""
    return f"Firewall {code(e.action)} to port {e.dst_port}{size}"


def _timeline(case: Case) -> list[Event]:
    """Pick the start and end of each detection plus every successful login."""
    chosen = {e.id: e for d in case.detections for e in (d.evidence[0], d.evidence[-1])}
    chosen |= {e.id: e for e in case.evidence if e.kind == "login_ok"}
    return sorted(chosen.values(), key=lambda e: (e.ts, e.id))[:TIMELINE_ROWS]


def to_markdown(cases: list[Case], suppressed: list[Detection], data: Dataset, playbook: dict) -> str:
    tally = Counter(c.priority for c in cases)
    out = [
        "# Security triage report",
        "",
        f"**{len(cases)} case(s)** from {len(data.events):,} events. "
        + ", ".join(f"Priority {p}: {tally[p]}" for p in PRIORITY_MEANING),
        "",
        "| Case | Priority | Verdict | What was found |",
        "|---|---|---|---|",
    ]
    for c in cases:
        titles = "; ".join(playbook["detections"][r]["title"] for r in c.rules)
        verdict = c.assessment.verdict.replace("_", " ")
        out.append(f"| {c.id} | **{c.priority}** {PRIORITY_MEANING[c.priority]} | {verdict} | {titles} |")
    out += ["", "All recommended actions need approval from an analyst. Nothing has been changed on any system.", ""]
    for c in cases:
        out += _case(c, data, playbook)
    if suppressed:
        out += ["## Suppressed: approved scanners", ""]
        out += [f"- {_host(d.actor, data)}: {prose(d.summary)} ({len(d.evidence)} events)" for d in suppressed]
        out.append("")
    out += ["## Data quality", ""]
    out += [f"- {name}: {count:,} lines read" for name, count in data.counts.items()]
    out += [f"- Warning: {prose(w)}" for w in data.warnings[:20]]
    if len(data.warnings) > 20:
        out.append(f"- {len(data.warnings) - 20} more warnings are in report.json")
    return "\n".join(out) + "\n"


def _case(c: Case, data: Dataset, playbook: dict) -> list[str]:
    a = c.assessment
    info = [playbook["detections"][r] for r in c.rules]

    def merged(key: str) -> str:
        return ", ".join(dict.fromkeys(item for i in info for item in i[key])) or "None mapped"

    out = [f"## {c.id}: priority {c.priority}", ""]
    out += [f"> **Review needed:** {prose(flag)}\n" for flag in a.review_flags]
    source = "AI agent" if a.method == "agent" else "playbook"
    out += [
        f"**Verdict:** {a.verdict.replace('_', ' ')} ({a.confidence} confidence, {source})",
        "",
        prose(a.summary),
        "",
        f"**Source:** {', '.join(_host(ip, data) for ip in dict.fromkeys(d.actor for d in c.detections))}  ",
        f"**Assets:** {', '.join(_host(ip, data) for ip in c.assets[:10])}",
        "",
        "**Why this priority**",
        "",
        *[f"- {prose(r)}" for r in c.reasons],
        "",
        "**Key events**",
        "",
        "| Time (UTC) | From | To | Event | Evidence |",
        "|---|---|---|---|---|",
    ]
    for e in _timeline(c):
        when = f"{e.ts:%Y-%m-%d %H:%M:%S}"
        out.append(f"| {when} | {code(e.src_ip)} | {_host(e.dst_ip, data)} | {_describe(e)} | {e.id} |")
    out += ["", "**Recommended actions**", ""]
    out += [f"- [ ] {playbook['actions'][action]}" for action in a.actions]
    if a.open_questions:
        out += ["", "**Open questions**", "", *[f"- {prose(q)}" for q in a.open_questions]]
    out += [
        "",
        "**Mapping**",
        "",
        f"- MITRE ATT&CK: {merged('attack')}",
        f"- NIST SP 800-53: {merged('nist')}",
        f"- ISO/IEC 27001:2022: {merged('iso')}",
        "",
    ]
    return out


def to_json(cases: list[Case], suppressed: list[Detection], data: Dataset) -> dict:
    def detection(d: Detection) -> dict:
        return {
            "rule": d.rule,
            "actor": d.actor,
            "targets": d.targets,
            "summary": d.summary,
            "first_seen": d.first.isoformat(),
            "last_seen": d.last.isoformat(),
            "evidence": [e.id for e in d.evidence],
        }

    return {
        "cases": [
            {
                "id": c.id,
                "priority": c.priority,
                "probability": c.probability,
                "impact": c.impact,
                "reasons": c.reasons,
                "assets": c.assets,
                "detections": [detection(d) for d in c.detections],
                "assessment": vars(c.assessment),
            }
            for c in cases
        ],
        "suppressed": [detection(d) for d in suppressed],
        "lines_read": data.counts,
        "warnings": data.warnings,
    }
