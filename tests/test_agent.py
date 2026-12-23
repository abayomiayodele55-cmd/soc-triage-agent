"""Agent checks with a scripted model, so they need no API key or network."""

import json
from types import SimpleNamespace

import pytest

from soc_triage.agent import TriageAgent
from soc_triage.cases import build_cases
from soc_triage.detections import detect
from soc_triage.parsers import load_dataset
from soc_triage.privacy import Pseudonymizer

from .test_pipeline import PLAYBOOK, ROOT, RULES

GOOD = {
    "verdict": "true_positive",
    "confidence": "high",
    "summary": "USER_1 was attacked.",
    "evidence": ["auth.log:25"],
    "actions": ["isolate_host"],
    "open_questions": [],
}


class ScriptedModel:
    """Plays back tool calls and records everything it was sent."""

    def __init__(self, *turns):
        self.turns = list(turns)
        self.sent = []
        self.messages = self

    def create(self, **request):
        self.sent.append(json.dumps(request["messages"], default=str))
        turn = self.turns.pop(0) if len(self.turns) > 1 else self.turns[0]
        if isinstance(turn, Exception):
            raise turn
        name, arguments = turn
        return SimpleNamespace(content=[SimpleNamespace(type="tool_use", id="1", name=name, input=arguments)])


@pytest.fixture(scope="module")
def loaded():
    data = load_dataset(ROOT / "data/sample")
    return data, build_cases(detect(data, RULES)[0], data, PLAYBOOK)


def investigate(loaded, *turns, case=0):
    data, cases = loaded
    model, log = ScriptedModel(*turns), []
    agent = TriageAgent(model, "test", "", data, PLAYBOOK, Pseudonymizer(data), log.append, max_steps=4)
    return agent.assess(cases[case]), model, log


def test_agent_investigates_then_submits(loaded):
    result, model, log = investigate(loaded, ("query_events", {"kind": "login_ok"}), ("submit_assessment", GOOD))
    assert result.method == "agent" and result.verdict == "true_positive"
    assert "total_matches" in model.sent[1]
    assert [entry["tool"] for entry in log] == ["query_events", "submit_assessment"]


def test_private_values_never_reach_the_model(loaded):
    data, _ = loaded
    _, model, _ = investigate(loaded, ("query_events", {}), ("get_asset", {"ip": "IP_1"}), ("submit_assessment", GOOD))
    sent = " ".join(model.sent)
    for private in ["10.0.1.10", "web01", "deploy", "Web Team"]:
        assert private not in sent
    assert "203.0.113.45" in sent  # the attacker's address is needed for the investigation


def test_placeholders_are_turned_back_into_real_values(loaded):
    data, _ = loaded
    result, _, _ = investigate(loaded, ("submit_assessment", GOOD))
    assert result.summary == f"{Pseudonymizer(data).unmask('USER_1')} was attacked."
    assert "USER_1" not in result.summary


@pytest.mark.parametrize(
    "change",
    [
        {"evidence": ["auth.log:99999"]},
        {"evidence": []},
        {"actions": ["delete_all_logs"]},
        {"verdict": "closed"},
        {"summary": ""},
        {"open_questions": "none"},
    ],
)
def test_bad_submission_is_rejected_then_corrected(loaded, change):
    result, model, log = investigate(loaded, ("submit_assessment", GOOD | change), ("submit_assessment", GOOD))
    assert result.method == "agent" and result.evidence == ["auth.log:25"]
    assert [entry["rejected"] for entry in log] == [True, False]


def test_agent_cannot_quietly_close_a_serious_case(loaded):
    _, cases = loaded
    result, _, _ = investigate(loaded, ("submit_assessment", GOOD | {"verdict": "likely_false_positive"}))
    assert result.review_flags and cases[0].priority == "A"


@pytest.mark.parametrize("turn", [ConnectionError("offline"), ("query_events", {}), ("run_command", {"cmd": "x"})])
def test_failure_falls_back_to_the_playbook(loaded, turn):
    result, _, _ = investigate(loaded, turn)
    assert result.method == "playbook" and "Playbook assessment used" in result.review_flags[0]


def test_masking_does_not_confuse_similar_addresses(loaded):
    data, _ = loaded
    privacy = Pseudonymizer(data)
    text = "10.0.1.5 then 10.0.1.10."
    assert "10.0." not in privacy.mask(text)
    assert privacy.unmask(privacy.mask(text)) == text
