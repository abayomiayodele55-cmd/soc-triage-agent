"""Group related detections into cases and rate them with a FRAP-style matrix."""

from __future__ import annotations

from .models import Assessment, Case, Dataset, Detection

LEVELS = ["low", "medium", "high"]
# (probability, impact) -> priority
MATRIX = {
    ("high", "high"): "A",
    ("high", "medium"): "B",
    ("high", "low"): "C",
    ("medium", "high"): "B",
    ("medium", "medium"): "B",
    ("medium", "low"): "C",
    ("low", "high"): "C",
    ("low", "medium"): "C",
    ("low", "low"): "D",
}
PRIORITY_MEANING = {"A": "Act now", "B": "Act soon", "C": "Monitor", "D": "No action needed"}


def build_cases(detections: list[Detection], data: Dataset, playbook: dict) -> list[Case]:
    cases = [_rate(items, data, playbook) for items in _correlate(detections, playbook)]
    cases.sort(key=lambda c: (c.priority, min(d.first for d in c.detections)))
    for number, case in enumerate(cases, 1):
        case.id = f"CASE-{number:03d}"
    return cases


def _correlate(detections: list[Detection], playbook: dict) -> list[list[Detection]]:
    """Link detections that share an actor, or where a host that was possibly
    compromised later becomes the actor itself (a follow-on stage)."""
    parent = list(range(len(detections)))

    def find(i: int) -> int:
        while parent[i] != i:
            i = parent[i]
        return i

    def follows(a: Detection, b: Detection) -> bool:
        compromise = playbook["detections"][a.rule].get("compromise", False)
        return compromise and b.actor in a.targets and b.last >= a.last

    for i, a in enumerate(detections):
        for j in range(i + 1, len(detections)):
            b = detections[j]
            if a.actor == b.actor or follows(a, b) or follows(b, a):
                parent[find(j)] = find(i)
    groups: dict[int, list[Detection]] = {}
    for i, detection in enumerate(detections):
        groups.setdefault(find(i), []).append(detection)
    return list(groups.values())


def _rate(detections: list[Detection], data: Dataset, playbook: dict) -> Case:
    info = playbook["detections"]
    reasons = []

    top = max(detections, key=lambda d: LEVELS.index(info[d.rule]["probability"]))
    probability = info[top.rule]["probability"]
    reasons.append(f"Probability is {probability}: {info[top.rule]['title'].lower()}")
    if probability != "high" and len({d.rule for d in detections}) >= 3:
        probability = LEVELS[LEVELS.index(probability) + 1]
        reasons.append(f"Raised to {probability}: three or more kinds of detection point to the same actor")

    involved = {ip for d in detections for ip in (d.actor, *d.targets) if data.is_internal(ip) or not _looks_like_ip(ip)}
    known = [data.assets[ip] for ip in involved if ip in data.assets]
    unknown = sorted(ip for ip in involved if ip not in data.assets)
    impact = max((a.criticality for a in known), key=LEVELS.index, default="medium")
    if known:
        host = min(a.hostname for a in known if a.criticality == impact)
        reasons.append(f"Impact is {impact}: {host} is rated {impact} in the asset inventory")
    if unknown:
        reasons.append(f"{len(unknown)} internal host(s) are missing from the asset inventory")
        if impact == "low" or not known:
            impact = "medium"
            reasons.append("Impact is medium: an unlisted host cannot be assumed to be low value")

    return Case(
        id="",
        detections=detections,
        probability=probability,
        impact=impact,
        priority=MATRIX[probability, impact],
        reasons=reasons,
        assets=sorted(involved),
    )


def _looks_like_ip(value: str) -> bool:
    return ":" in value or value.replace(".", "").isdigit()


def playbook_assessment(case: Case, playbook: dict) -> Assessment:
    """The assessment used without an AI model, and whenever the agent cannot finish."""
    info = playbook["detections"]
    compromise = any(info[r].get("compromise") for r in case.rules)
    if compromise:
        verdict, confidence = "likely_true_positive", "medium"
        questions = ["What did the source do on the host after the event?"]
    else:
        verdict, confidence = "needs_more_data", "low"
        questions = ["Is this activity expected for the asset or its owner?"]
    if "exploit_on_vulnerable_host" in case.rules:
        questions.append("Did the exploit attempt succeed? The alert alone only shows an attempt.")
    if "large_outbound" in case.rules:
        questions.append("What data was sent, and is the destination approved?")
    wanted = {a for r in case.rules for a in info[r]["actions"]}
    return Assessment(
        verdict=verdict,
        confidence=confidence,
        summary=". ".join(d.summary for d in case.detections) + ".",
        evidence=[e for d in case.detections for e in dict.fromkeys((d.evidence[0].id, d.evidence[-1].id))],
        actions=[a for a in playbook["actions"] if a in wanted],
        open_questions=questions,
    )
