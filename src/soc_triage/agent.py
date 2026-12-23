"""The investigating agent: Claude with read-only tools and checks on its output.

Safety does not depend on the model behaving well:
- Every tool only reads the loaded dataset. None can change a system.
- Priority comes from the risk matrix. The agent cannot change it.
- An assessment that cites unknown events or unlisted actions is rejected.
- If the model fails or runs out of steps, the playbook assessment is used.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime
from typing import Any

from .cases import playbook_assessment
from .models import Assessment, Case, Dataset
from .privacy import Pseudonymizer

MAX_RESULTS = 50
VERDICTS = ["true_positive", "likely_true_positive", "needs_more_data", "likely_false_positive"]
CONFIDENCE = ["high", "medium", "low"]


def _tool(name: str, description: str, properties: dict, required: list[str]) -> dict:
    schema = {"type": "object", "properties": properties, "required": required, "additionalProperties": False}
    return {"name": name, "description": description, "input_schema": schema}


def tool_definitions(playbook: dict) -> list[dict]:
    text, strings = {"type": "string"}, {"type": "array", "items": {"type": "string"}}
    return [
        _tool(
            "query_events",
            f"Search all log events, not only those in the case. Filters combine with AND. "
            f"Returns up to {MAX_RESULTS} events in time order, plus the total number that matched.",
            {
                "ip": {**text, "description": "Match as source or destination"},
                "user": text,
                "kind": {"type": "string", "enum": ["login_failed", "login_ok", "ids", "firewall"]},
                "start": {**text, "description": "ISO 8601 time, inclusive"},
                "end": {**text, "description": "ISO 8601 time, inclusive"},
            },
            [],
        ),
        _tool("get_asset", "Look up a host's name, criticality, owner and purpose.", {"ip": text}, ["ip"]),
        _tool("get_vulnerabilities", "List scanner findings for a host.", {"ip": text}, ["ip"]),
        _tool(
            "submit_assessment",
            "Submit the final assessment for human review. Call this once, when the investigation is done.",
            {
                "verdict": {"type": "string", "enum": VERDICTS},
                "confidence": {"type": "string", "enum": CONFIDENCE},
                "summary": {**text, "description": "What happened and why you think so, in 2 to 5 sentences"},
                "evidence": {**strings, "description": "Ids of the events that support the verdict"},
                "actions": {"type": "array", "items": {"type": "string", "enum": list(playbook["actions"])}},
                "open_questions": strings,
            },
            ["verdict", "confidence", "summary", "evidence", "actions", "open_questions"],
        ),
    ]


class TriageAgent:
    def __init__(
        self,
        client: Any,
        model: str,
        system_prompt: str,
        data: Dataset,
        playbook: dict,
        privacy: Pseudonymizer,
        audit: Callable[[dict], None] = lambda entry: None,
        max_steps: int = 12,
    ):
        self.client = client
        self.model = model
        self.system_prompt = system_prompt
        self.data = data
        self.playbook = playbook
        self.privacy = privacy
        self.audit = audit
        self.max_steps = max_steps
        self.tools = tool_definitions(playbook)
        self._event_ids = {e.id for e in data.events}

    def assess(self, case: Case) -> Assessment:
        try:
            result = self._investigate(case)
            reason = "the agent reached its step limit"
        except Exception as error:  # any API or network failure must still yield a report
            result, reason = None, f"the agent failed ({type(error).__name__})"
            self.audit({"case": case.id, "event": "error", "detail": str(error)[:500]})
        if result:
            return result
        fallback = playbook_assessment(case, self.playbook)
        fallback.review_flags.append(f"Playbook assessment used because {reason}")
        return fallback

    def _investigate(self, case: Case) -> Assessment | None:
        briefing = json.dumps(self.privacy.mask(self._briefing(case)), indent=1)
        messages: list[dict] = [{"role": "user", "content": f"Investigate this case.\n<case_data>\n{briefing}\n</case_data>"}]
        for step in range(1, self.max_steps + 1):
            response = self.client.messages.create(
                model=self.model, max_tokens=4096, system=self.system_prompt, tools=self.tools, messages=messages
            )
            messages.append({"role": "assistant", "content": response.content})
            calls = [block for block in response.content if block.type == "tool_use"]
            if not calls:
                messages.append({"role": "user", "content": "Finish by calling submit_assessment."})
                continue
            results = []
            for call in calls:
                arguments = self.privacy.unmask(call.input)
                error, output = False, None
                try:
                    output = self._run(call.name, arguments, case)
                except (ValueError, KeyError, TypeError) as problem:
                    error, output = True, {"error": str(problem)}
                self.audit({"case": case.id, "step": step, "tool": call.name, "input": arguments, "rejected": error})
                if isinstance(output, Assessment):
                    return output
                content = json.dumps(self.privacy.mask(output))
                results.append({"type": "tool_result", "tool_use_id": call.id, "content": content, "is_error": error})
            messages.append({"role": "user", "content": results})
        return None

    def _briefing(self, case: Case) -> dict:
        info = self.playbook["detections"]
        return {
            "id": case.id,
            "priority": case.priority,
            "reasons": case.reasons,
            "detections": [
                {
                    "rule": d.rule,
                    "title": info[d.rule]["title"],
                    "summary": d.summary,
                    "actor": d.actor,
                    "targets": d.targets[:20],
                    "first_seen": d.first.isoformat(),
                    "last_seen": d.last.isoformat(),
                    "event_count": len(d.evidence),
                    "sample_events": [e.to_dict() for e in dict.fromkeys((*d.evidence[:3], *d.evidence[-3:]))],
                }
                for d in case.detections
            ],
        }

    def _run(self, name: str, args: dict, case: Case) -> dict | Assessment:
        if name == "query_events":
            return self._query(**args)
        if name == "get_asset":
            asset = self.data.assets.get(args["ip"])
            return vars(asset) if asset else {"result": "Not in the asset inventory"}
        if name == "get_vulnerabilities":
            return {"findings": [vars(v) for v in self.data.vulnerabilities if v.ip == args["ip"]]}
        if name == "submit_assessment":
            return self._accept(args, case)
        raise ValueError(f"Unknown tool: {name}")

    def _query(self, ip: str = "", user: str = "", kind: str = "", start: str = "", end: str = "") -> dict:
        since, until = _time(start), _time(end)
        matches = [
            e
            for e in self.data.events
            if (not ip or ip in (e.src_ip, e.dst_ip))
            and (not user or e.user == user)
            and (not kind or e.kind == kind)
            and (not since or e.ts >= since)
            and (not until or e.ts <= until)
        ]
        return {"total_matches": len(matches), "events": [e.to_dict() for e in matches[:MAX_RESULTS]]}

    def _accept(self, args: dict, case: Case) -> Assessment:
        """Check the submission. A ValueError goes back to the model so it can correct it."""
        if args["verdict"] not in VERDICTS or args["confidence"] not in CONFIDENCE:
            raise ValueError("Unknown verdict or confidence level")
        if not isinstance(args["summary"], str) or not args["summary"].strip():
            raise ValueError("Write a summary")
        for name in ("evidence", "actions", "open_questions"):
            if not isinstance(args[name], list) or not all(isinstance(item, str) for item in args[name]):
                raise ValueError(f"{name} must be a list of strings")
        if unknown := set(args["evidence"]) - self._event_ids:
            raise ValueError(f"These event ids do not exist: {sorted(unknown)}")
        if not args["evidence"]:
            raise ValueError("Cite at least one event id as evidence")
        if unlisted := set(args["actions"]) - set(self.playbook["actions"]):
            raise ValueError(f"These actions are not in the playbook: {sorted(unlisted)}")
        flags = []
        if case.priority in "AB" and args["verdict"] == "likely_false_positive":
            flags.append(f"The agent suggests closing a priority {case.priority} case. Confirm before closing.")
        fields = ("verdict", "confidence", "summary", "evidence", "actions", "open_questions")
        return Assessment(**{f: args[f] for f in fields}, method="agent", review_flags=flags)


def _time(value: str) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Include a time zone, for example 2026-03-02T01:00:00+00:00")
    return parsed
