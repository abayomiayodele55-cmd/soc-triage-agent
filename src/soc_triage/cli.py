"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .agent import TriageAgent
from .cases import PRIORITY_MEANING, build_cases, playbook_assessment
from .detections import detect
from .parsers import load_dataset
from .privacy import Pseudonymizer
from .report import to_json, to_markdown

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL = "claude-sonnet-5-6"


def load_env(path: Path) -> None:
    """Read KEY=value lines from .env without overriding real environment variables."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        key, separator, value = line.partition("=")
        if separator and not key.strip().startswith("#") and value.strip():
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc-triage", description="Triage security logs into prioritized cases.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--data", type=Path, default=ROOT / "data" / "sample", help="folder of logs (default: sample data)")
    parser.add_argument("--out", type=Path, default=Path("reports"), help="folder for the reports")
    parser.add_argument("--config", type=Path, default=ROOT / "config", help="folder with rules.toml and playbook.toml")
    parser.add_argument("--year", type=int, help="year for logs that do not record one (default: this year)")
    parser.add_argument("--agent", action="store_true", help="investigate with Claude (needs ANTHROPIC_API_KEY)")
    parser.add_argument("--max-cases", type=int, default=10, help="most cases the agent investigates, highest priority first")
    parser.add_argument("--no-mask", action="store_true", help="send real usernames, hosts and internal IPs to the API")
    return parser


def make_client():
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise ValueError("--agent needs ANTHROPIC_API_KEY. Copy .env.example to .env and add your key.")
    try:
        import anthropic
    except ImportError as error:
        raise ValueError('--agent needs the Anthropic package: pip install -e ".[agent]"') from error
    return anthropic.Anthropic()


def run(args: argparse.Namespace) -> None:
    rules = tomllib.loads((args.config / "rules.toml").read_text(encoding="utf-8"))
    playbook = tomllib.loads((args.config / "playbook.toml").read_text(encoding="utf-8"))
    client = make_client() if args.agent else None

    data = load_dataset(args.data, args.year)
    active, suppressed = detect(data, rules)
    cases = build_cases(active, data, playbook)
    args.out.mkdir(parents=True, exist_ok=True)

    for case in cases:
        case.assessment = playbook_assessment(case, playbook)
    if client:
        with (args.out / "audit.jsonl").open("a", encoding="utf-8") as log:

            def audit(entry: dict) -> None:
                log.write(json.dumps({"at": datetime.now(UTC).isoformat(), **entry}) + "\n")
                log.flush()

            agent = TriageAgent(
                client=client,
                model=os.environ.get("SOC_TRIAGE_MODEL", DEFAULT_MODEL),
                system_prompt=(ROOT / "prompts" / "system.md").read_text(encoding="utf-8"),
                data=data,
                playbook=playbook,
                privacy=Pseudonymizer(data, enabled=not args.no_mask),
                audit=audit,
            )
            for case in cases[: args.max_cases]:
                print(f"Investigating {case.id}...")
                case.assessment = agent.assess(case)

    (args.out / "report.md").write_text(to_markdown(cases, suppressed, data, playbook), encoding="utf-8")
    (args.out / "report.json").write_text(json.dumps(to_json(cases, suppressed, data), indent=2), encoding="utf-8")

    print(f"{len(data.events):,} events, {len(cases)} cases, {len(suppressed)} suppressed, {len(data.warnings)} warnings")
    for case in cases:
        titles = "; ".join(playbook["detections"][r]["title"] for r in case.rules)
        print(f"  {case.id}  {case.priority} ({PRIORITY_MEANING[case.priority]})  {titles}")
    print(f"Report: {args.out / 'report.md'}")


def main(argv: list[str] | None = None) -> int:
    load_env(ROOT / ".env")
    try:
        run(build_parser().parse_args(argv))
    except (OSError, ValueError, KeyError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0
