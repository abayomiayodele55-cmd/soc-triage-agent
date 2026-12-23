# Security triage report

**3 case(s)** from 1,104 events. Priority A: 1, Priority B: 1, Priority C: 1, Priority D: 0

| Case | Priority | Verdict | What was found |
|---|---|---|---|
| CASE-001 | **A** Act now | likely true positive | Network or port scan; Exploit attempt against a host with that open vulnerability; Password guessing against one account; Successful login after repeated failures; Unusually large outbound transfer |
| CASE-002 | **B** Act soon | needs more data | Password spraying across many accounts |
| CASE-003 | **C** Monitor | needs more data | Intrusion detection alert |

All recommended actions need approval from an analyst. Nothing has been changed on any system.

## CASE-001: priority A

**Verdict:** likely true positive (medium confidence, playbook)

26 ports probed on 1 host(s). Exploit attempt for CVE-2021-41773, which is open on the target. 24 failed logins from one source against one account. Login succeeded after 24 failures from the same source. 1,080 MB sent to one external address.

**Source:** `203.0.113.45`, `10.0.1.10` (web01)  
**Assets:** `10.0.1.10` (web01)

**Why this priority**

- Probability is high: exploit attempt against a host with that open vulnerability
- Impact is high: web01 is rated high in the asset inventory

**Key events**

| Time (UTC) | From | To | Event | Evidence |
|---|---|---|---|---|
| 2026-03-02 02:00:20 | `203.0.113.45` | `10.0.1.10` (web01) | Firewall `deny` to port 20 | firewall.csv:48 |
| 2026-03-02 02:00:45 | `203.0.113.45` | `10.0.1.10` (web01) | Firewall `deny` to port 45 | firewall.csv:74 |
| 2026-03-02 02:12:00 | `203.0.113.45` | `10.0.1.10` (web01) | IDS alert: `WEB-ATTACK Apache path traversal attempt (CVE-2021-41773)` | snort.alert:1 |
| 2026-03-02 02:12:40 | `203.0.113.45` | `10.0.1.10` (web01) | IDS alert: `WEB-ATTACK Apache path traversal attempt (CVE-2021-41773)` | snort.alert:3 |
| 2026-03-02 02:30:00 | `203.0.113.45` | `10.0.1.10` (web01) | Failed login as `deploy` | auth.log:1 |
| 2026-03-02 02:34:36 | `203.0.113.45` | `10.0.1.10` (web01) | Failed login as `deploy` | auth.log:24 |
| 2026-03-02 02:35:10 | `203.0.113.45` | `10.0.1.10` (web01) | **Successful login** as `deploy` | auth.log:25 |
| 2026-03-02 03:06:00 | `10.0.1.10` | `198.51.100.77` | Firewall `allow` to port 443, 180 MB | firewall.csv:93 |
| 2026-03-02 03:26:00 | `10.0.1.10` | `198.51.100.77` | Firewall `allow` to port 443, 180 MB | firewall.csv:106 |

**Recommended actions**

- [ ] Preserve logs, memory and disk before making changes
- [ ] Isolate the affected host from the network
- [ ] Disable the affected account and reset its credentials
- [ ] Block the source address at the perimeter firewall
- [ ] Block outbound traffic to the destination address
- [ ] Patch the vulnerability or apply a compensating control
- [ ] Confirm with the asset owner whether the activity was expected
- [ ] Require multi-factor authentication for remote access
- [ ] Review account lockout and login rate limits
- [ ] Review firewall rules for unneeded exposure

**Open questions**

- What did the source do on the host after the event?
- Did the exploit attempt succeed? The alert alone only shows an attempt.
- What data was sent, and is the destination approved?

**Mapping**

- MITRE ATT&CK: T1046 Network Service Discovery, T1190 Exploit Public-Facing Application, T1110.001 Password Guessing, T1110 Brute Force, T1078 Valid Accounts, T1048 Exfiltration Over Alternative Protocol
- NIST SP 800-53: SC-7 Boundary Protection, SI-4 System Monitoring, SI-2 Flaw Remediation, RA-5 Vulnerability Monitoring and Scanning, IR-4 Incident Handling, AC-7 Unsuccessful Logon Attempts, AC-2 Account Management, IA-5 Authenticator Management, AC-4 Information Flow Enforcement
- ISO/IEC 27001:2022: A.8.20 Networks security, A.8.16 Monitoring activities, A.8.8 Management of technical vulnerabilities, A.5.26 Response to information security incidents, A.8.5 Secure authentication, A.8.12 Data leakage prevention

## CASE-002: priority B

**Verdict:** needs more data (low confidence, playbook)

15 accounts tried by one source (15 attempts).

**Source:** `198.51.100.23`  
**Assets:** `10.0.1.5` (vpn01)

**Why this priority**

- Probability is medium: password spraying across many accounts
- Impact is medium: vpn01 is rated medium in the asset inventory

**Key events**

| Time (UTC) | From | To | Event | Evidence |
|---|---|---|---|---|
| 2026-03-02 11:00:00 | `198.51.100.23` | `10.0.1.5` (vpn01) | Failed login as `admin` | auth.log:89 |
| 2026-03-02 11:10:30 | `198.51.100.23` | `10.0.1.5` (vpn01) | Failed login as `ops from 10.0.9.5 port 22` | auth.log:105 |

**Recommended actions**

- [ ] Block the source address at the perimeter firewall
- [ ] Require multi-factor authentication for remote access
- [ ] Review account lockout and login rate limits

**Open questions**

- Is this activity expected for the asset or its owner?

**Mapping**

- MITRE ATT&CK: T1110.003 Password Spraying
- NIST SP 800-53: AC-7 Unsuccessful Logon Attempts, IA-2 Identification and Authentication
- ISO/IEC 27001:2022: A.8.5 Secure authentication, A.8.16 Monitoring activities

## CASE-003: priority C

**Verdict:** needs more data (low confidence, playbook)

EXPLOIT Log4j JNDI lookup (CVE-2021-44228). The scanner records CVE-2021-44228 as fixed on the target.

**Source:** `203.0.113.99`  
**Assets:** `10.0.4.40` (dev01)

**Why this priority**

- Probability is medium: intrusion detection alert
- Impact is low: dev01 is rated low in the asset inventory

**Key events**

| Time (UTC) | From | To | Event | Evidence |
|---|---|---|---|---|
| 2026-03-02 14:00:00 | `203.0.113.99` | `10.0.4.40` (dev01) | IDS alert: `EXPLOIT Log4j JNDI lookup (CVE-2021-44228)` | snort.alert:5 |

**Recommended actions**

- [ ] Block the source address at the perimeter firewall
- [ ] Review firewall rules for unneeded exposure

**Open questions**

- Is this activity expected for the asset or its owner?

**Mapping**

- MITRE ATT&CK: None mapped
- NIST SP 800-53: SI-4 System Monitoring, SC-7 Boundary Protection
- ISO/IEC 27001:2022: A.8.16 Monitoring activities, A.8.20 Networks security

## Suppressed: approved scanners

- `10.0.9.5` (scanner01): 60 ports probed on 3 host(s) (60 events)
- `10.0.9.5` (scanner01): SCAN SNMP agent probe (1 events)

## Data quality

- assets.csv: 6 lines read
- vulnerabilities.csv: 3 lines read
- auth.log: 205 lines read
- snort.alert: 6 lines read
- firewall.csv: 893 lines read
