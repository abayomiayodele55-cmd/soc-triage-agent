"""End to end checks on the sample data, plus the tricky cases for each stage."""

import json
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from soc_triage.cases import MATRIX, build_cases
from soc_triage.cli import main
from soc_triage.detections import detect, in_window
from soc_triage.models import Dataset, Event
from soc_triage.parsers import load_dataset
from soc_triage.report import code, prose

ROOT = Path(__file__).resolve().parents[1]
RULES = tomllib.loads((ROOT / "config/rules.toml").read_text(encoding="utf-8"))
PLAYBOOK = tomllib.loads((ROOT / "config/playbook.toml").read_text(encoding="utf-8"))
T0 = datetime(2026, 3, 2, tzinfo=UTC)


def event(n, minutes=0.0, **fields):
    return Event(**{"id": f"t:{n}", "ts": T0 + timedelta(minutes=minutes), "kind": "firewall", "src_ip": "10.0.0.1"} | fields)


def login(n, minutes, ok=False, user="root", src="203.0.113.1"):
    return event(n, minutes, kind="login_ok" if ok else "login_failed", src_ip=src, dst_ip="10.0.0.2", user=user)


def rules_hit(events):
    return [d.rule for d in detect(Dataset(events=events), RULES)[0]]


@pytest.fixture(scope="module")
def sample():
    data = load_dataset(ROOT / "data/sample")
    active, suppressed = detect(data, RULES)
    return data, build_cases(active, data, PLAYBOOK), suppressed


def test_sample_finds_exactly_the_planted_attacks(sample):
    _, cases, _ = sample
    assert [(c.priority, set(c.rules)) for c in cases] == [
        ("A", {"port_scan", "exploit_on_vulnerable_host", "brute_force", "login_after_failures", "large_outbound"}),
        ("B", {"password_spray"}),
        ("C", {"ids_alert"}),
    ]


def test_approved_scanner_is_suppressed_but_reported(sample):
    _, _, suppressed = sample
    assert {d.actor for d in suppressed} == {"10.0.9.5"}


def test_approved_scanner_still_alerts_on_compromise():
    events = [login(i, i, src="10.0.9.5") for i in range(6)] + [login(6, 7, ok=True, src="10.0.9.5")]
    assert rules_hit(events) == ["login_after_failures"]


def test_exploit_on_patched_host_is_not_rated_as_vulnerable(sample):
    _, cases, _ = sample
    assert "as fixed on the target" in cases[2].detections[0].summary


def test_username_cannot_spoof_the_source_address(sample):
    data, _, _ = sample
    spoof = next(e for e in data.events if e.user.startswith("ops from"))
    assert spoof.src_ip == "198.51.100.23"


def test_brute_force_threshold_and_window():
    assert "brute_force" in rules_hit([login(i, i * 0.5) for i in range(10)])
    assert rules_hit([login(i, i * 0.5) for i in range(9)]) == []
    assert rules_hit([login(i, i * 5) for i in range(10)]) == []


def test_a_few_typos_before_a_login_are_not_an_alert():
    assert rules_hit([login(i, i) for i in range(4)] + [login(9, 5, ok=True)]) == []


def test_login_before_failures_is_not_a_compromise():
    assert rules_hit([login(0, 0, ok=True)] + [login(i, i) for i in range(1, 7)]) == []


def test_large_outbound_adds_up_split_transfers_and_ignores_internal_backups():
    def send(dst):
        return [event(i, i, dst_ip=dst, action="allow", bytes_out=200_000_000) for i in range(3)]

    assert rules_hit(send("198.51.100.9")) == ["large_outbound"]
    assert rules_hit(send("10.0.3.30")) == []


def test_window_drops_events_outside_it():
    events = [event(0, 0), event(1, 100), event(2, 101), event(3, 102), event(4, 300)]
    assert [e.id for e in in_window(events, 5, 3)] == ["t:1", "t:2", "t:3"]


def test_unrelated_attackers_stay_in_separate_cases():
    events = [login(i, i * 0.5, src="203.0.113.1") for i in range(10)]
    events += [login(i + 50, i * 0.5, src="203.0.113.2") for i in range(10)]
    data = Dataset(events=sorted(events, key=lambda e: e.ts))
    assert len(build_cases(detect(data, RULES)[0], data, PLAYBOOK)) == 2


def test_unlisted_internal_host_is_not_assumed_low_impact():
    data = Dataset(events=[login(i, i * 0.5) for i in range(10)])
    case = build_cases(detect(data, RULES)[0], data, PLAYBOOK)[0]
    assert case.impact == "medium"


def test_matrix_covers_every_combination():
    assert len(MATRIX) == 9


def test_playbook_and_rules_are_consistent():
    for info in PLAYBOOK["detections"].values():
        assert info["probability"] in {"low", "medium", "high"}
        assert set(info["actions"]) <= set(PLAYBOOK["actions"])


def test_broken_lines_become_warnings(tmp_path):
    (tmp_path / "snort.alert").write_text("garbage\n")
    (tmp_path / "firewall.csv").write_text(
        "timestamp,src_ip,dst_ip,dst_port,protocol,action,bytes_out\nnot-a-date,10.0.0.1,10.0.0.2,1,tcp,allow,0\n"
    )
    data = load_dataset(tmp_path)
    assert len(data.warnings) == 2 and not data.events


def test_classic_syslog_and_snort_dates_use_the_given_year(tmp_path):
    (tmp_path / "auth.log").write_text(
        "Mar  2 01:00:00 web01 sshd[1]: Failed password for root from 203.0.113.1 port 9 ssh2\n"
        "Mar  2 01:00:01 web01 CRON[2]: session opened\n"
    )
    (tmp_path / "snort.alert").write_text(
        "03/02-01:00:02.5  [**] [1:1:1] Ping [**] [Classification: Misc] [Priority: 3] {ICMP} 203.0.113.1 -> 10.0.0.2\n"
    )
    data = load_dataset(tmp_path, year=2025)
    assert [e.ts.year for e in data.events] == [2025, 2025] and not data.warnings


def test_report_neutralizes_hostile_text():
    assert "|" not in code("a|b`<script>`\n# x") and "\n" not in code("a\nb")
    assert prose("<img> [x](y)").startswith("\\<img\\>")


def test_cli_writes_reports(tmp_path, capsys):
    assert main(["--out", str(tmp_path)]) == 0
    report = json.loads((tmp_path / "report.json").read_text())
    assert [c["priority"] for c in report["cases"]] == ["A", "B", "C"]
    assert "CASE-001" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_cli_explains_missing_data(tmp_path, capsys):
    assert main(["--data", str(tmp_path / "nope"), "--out", str(tmp_path)]) == 1
    assert "not found" in capsys.readouterr().err


def test_cli_agent_needs_a_key(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr("soc_triage.cli.load_env", lambda path: None)
    assert main(["--agent", "--out", str(tmp_path)]) == 1
    assert "ANTHROPIC_API_KEY" in capsys.readouterr().err
