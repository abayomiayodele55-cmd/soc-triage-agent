# SOC Triage Agent

An AI agent that reads raw security logs, groups related alerts into cases and gives an analyst a prioritized report with the evidence behind every finding.

![CI](../../actions/workflows/ci.yml/badge.svg)

**Demo:** see the [sample report](docs/sample-report.md), produced from the invented logs in this repo.

```text
1,104 events, 3 cases, 2 suppressed, 0 warnings
  CASE-001  A (Act now)  Port scan; exploit attempt; password guessing; successful login; large outbound transfer
  CASE-002  B (Act soon)  Password spraying across many accounts
  CASE-003  C (Monitor)  Intrusion detection alert
```

(Titles shortened here.)

## Why

One attack can set off dozens of alerts in different tools. An analyst has to connect them, check which systems matter, decide what is urgent and write it up. This agent does that first pass and leaves the decisions to a person.

## Features

- **Reads common log formats:** Linux SSH logs, Snort alerts and firewall CSV exports, plus an asset inventory and vulnerability scan results
- **Seven detections:** password guessing, password spraying, login after repeated failures, port scans, IDS alerts, exploit attempts on hosts known to be vulnerable, and large outbound transfers
- **Connects the stages of an attack:** a scan, a break-in and a data transfer become one case
- **Explains its priorities:** a FRAP-style matrix rates probability and impact from A (act now) to D
- **Maps findings** to MITRE ATT&CK, NIST SP 800-53 and ISO/IEC 27001:2022
- **Works without an AI key:** the default mode is rule based and runs offline
- **Agent mode:** Claude investigates each case with read-only tools, looks for evidence for and against, then submits an assessment

## How it works

```mermaid
flowchart LR
    A[Logs and inventory] --> B[Parse]
    B --> C[Detect]
    C --> D[Group into cases]
    D --> E[Rate A to D]
    E --> F{Agent mode?}
    F -- No --> G[Playbook assessment]
    F -- Yes --> H[Claude investigates]
    H --> I[Check the output]
    I -- Rejected --> H
    I -- Accepted --> J[Report]
    G --> J
    J --> K[Analyst decides]
```

## Security design

Logs contain text written by attackers, so the agent treats the model as untrusted too.

| Risk | Control |
|---|---|
| A log line tells the AI what to do (prompt injection) | The agent has no tool that can change a system. Limits are enforced in code, not only in the prompt |
| The AI plays down a serious case | Priority comes from the matrix and the AI cannot change it. Closing an A or B case raises a review flag |
| The AI invents evidence | Every cited event id must exist, or the submission is rejected |
| The AI suggests something dangerous | It can only pick actions from `config/playbook.toml`, and a person must approve each one |
| Private data leaves the network | Usernames, hostnames, owners and internal IPs become placeholders before any API call |
| The API fails or the agent loops | It stops at a step limit and uses the playbook assessment instead |
| A username fakes a source address or breaks the report | The parser reads the address sshd wrote, and log text is escaped in the report |

The sample logs include a prompt injection and a spoofed address, and the tests check these controls.

## Tech stack

Python standard library for the core, the Anthropic SDK for agent mode, pytest, Ruff and GitHub Actions.

## Requirements

- Python 3.11 or newer
- An [Anthropic API key](https://platform.claude.com), only for agent mode

## Setup

Download or clone this repo, open a terminal in its folder, then:

**Windows PowerShell**

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -e .
```

**macOS or Linux**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
```

## Run

The commands below are for Windows. On macOS or Linux, use `.venv/bin/python`.

```powershell
# Sample data, no key needed
.venv\Scripts\python -m soc_triage

# Your own logs
.venv\Scripts\python -m soc_triage --data path\to\logs --out reports
```

Open `reports/report.md`. `reports/report.json` has the same findings for other tools.

**Agent mode**

```powershell
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env      # then add your key
.venv\Scripts\python -m soc_triage --agent
```

API calls cost money. `--max-cases` limits how many cases the agent investigates (default 10, highest priority first). Every tool call is saved in `reports/audit.jsonl`.

## Input files

Put any of these in one folder. At least one log file is needed.

| File | Contents |
|---|---|
| `auth.log` | sshd log, with ISO or classic syslog times |
| `snort.alert` | Snort "fast" alerts |
| `firewall.csv` | `timestamp,src_ip,dst_ip,dst_port,protocol,action,bytes_out` |
| `assets.csv` | `hostname,ip,criticality,owner,description` |
| `vulnerabilities.csv` | `ip,cve,severity,title,status` |

Times without a zone are read as UTC. Use `--year` for logs that do not record the year.

## Environment variables

| Name | Purpose | Where to get it |
|---|---|---|
| `ANTHROPIC_API_KEY` | Agent mode only | platform.claude.com |
| `SOC_TRIAGE_MODEL` | Optional: use a different Claude model | Default is `claude-sonnet-5-6` |

## Project structure

```text
config/     detection thresholds and the response playbook
prompts/    the agent's instructions
src/        parsers, detections, cases, agent, privacy, report
tests/      pipeline and agent tests (no key needed)
data/       invented sample logs
scripts/    sample data generator
```

## Tests

```powershell
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m pytest
```

## Limits

- It is a portfolio project that has been tested on invented data only. Tune `config/rules.toml` before trying it on real logs.
- It reads files in batches. It is not a live SIEM.
- Masking covers values it knows from the logs and inventory. Free text in an alert could still hold something private, so get approval before sending work data to any API.
- The audit log and reports contain real values. Protect them like the logs.

## License

[MIT](LICENSE)
