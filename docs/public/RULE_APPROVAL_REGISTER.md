# Rule approval register

The NovrSOC rule catalogue lists the 16 Wazuh rules that may open or update a managed case. This register records, for
each rule, what it detects, how it becomes a case, and whether the owner has approved it. **The owner approved all 16 rules
for the NovrSOC catalogue and case qualification on 2026-12-08.** Approval is not activation: nothing is activated by
reading, building or deploying the software. A rule acts only after an operator imports a reviewed catalogue file on
Server 2 (below), and 92213 also needs its tuning rule installed on the manager first.

## How a rule becomes active

A rule acts only when its catalogue row is both `verified` and `enabled`
(`alert_rule_policies`; the automation engine reads `WHERE verified AND enabled`). Rows are written by one command, run on
Server 2 in the API container, and it needs the owner's approval of the exact file:

```
python -m app.cli rule-catalogue verify                       # reads each rule's real definition from the manager (read-only)
python -m app.cli rule-catalogue import --file <file> --approve <sha256 of that file>
```

`import` refuses a rule the manager does not define, refuses a rule whose Wazuh level no longer matches the level the
catalogue was reviewed against, and refuses a file whose SHA-256 differs from the one given.

| File | State it loads | SHA-256 |
|---|---|---|
| `deploy/catalogue/proposed-rule-catalogue.json` | all 16 rules `enabled: false` (inert) | `1ff9b7328889a55094b8a771d274775394055d1a3582d5fa2732c1cd9281d535` |
| `deploy/catalogue/approved-rule-catalogue-stage1.json` | 15 rules `enabled: true`; 92213 `enabled: false` (waits for its tuning) | `753cdce5676e17a805aa859dff66aeb9debc61782d16fc735f9f9d7b6925b44e` |
| `deploy/catalogue/approved-rule-catalogue.json` | all 16 rules `enabled: true` | `c147e1db0e88308454af3a9419e07da28696e1955596a9e2c4d8df57fc793c35` |

The files differ only in `enabled`. A test (`test_rule_catalogue_fixtures.py`) fails if any of them changes without this
register being re-reviewed.

**Loading procedure (approved rules).** All three steps run on Server 2 in the API container, each needs its own change
window, and none restarts the Wazuh manager.

1. `python -m app.cli rule-catalogue verify` (read-only). Every rule id must be defined by the manager at the level shown
   below. If a level or a rule differs, stop and report the exact difference: the register is not changed silently.
2. Import `approved-rule-catalogue-stage1.json` with `--approve 753cdce5676e17a805aa859dff66aeb9debc61782d16fc735f9f9d7b6925b44e`.
   15 rules become active; 92213 stays catalogued and inactive. (To bring rules in more slowly, import the inert file first
   and then stage 1; the engine needs no restart either way.)
3. After the 92213 tuning rule is installed and validated on the manager (see the 92213 section), import
   `approved-rule-catalogue.json` with `--approve c147e1db0e88308454af3a9419e07da28696e1955596a9e2c4d8df57fc793c35`.

Rollback: import `proposed-rule-catalogue.json` (all inactive). Alerts are never deleted; open cases stay open.

## What the engine does with an active rule

- **Class A** opens a case on the first alert. **Class B** waits until `threshold_count` alerts of the same incident group
  and entity fall inside `threshold_window_minutes`, then opens one case holding all of them. An alert below the threshold is
  recorded as `threshold_pending`. The count includes alerts of that rule and endpoint already stored inside the window,
  whenever they arrived, so the first alert after a class B rule is enabled can open a case at once from alerts that were
  already there. Only a new alert (received after the organization's automation start time) can trigger a case; older
  alerts are never acted on by themselves, they count only as part of a threshold.
- **Dedup key** (the case's `correlation_key`): `incident_group|endpoint`, where the endpoint is `agent:<agent id>`
  (a Wazuh-manager event from agent 000 uses the registered log source instead, so two senders never share a case). The
  `endpoint_user` rule adds `|user:<account>`. The same endpoint in two incident groups gives two cases.
- **Join, escalate, reopen.** An open case of the same key whose last alert is inside `correlation_window_minutes` takes the
  alert (a higher case severity escalates it). A case resolved within `reopen_window_minutes` is reopened. Otherwise a new
  case opens, related to the earlier one.
- **Severity** is the catalogue's `case_severity`, not the Wazuh level.
- **Response.** A new, reopened or escalated case starts the built-in standard playbook once. It is a dry run, and its
  containment step waits for a second person. Nothing is contained automatically (`SOAR_POLICY.md`, section 0).
- **Suppressions** of an organization (rule, agent, source network, account) stop an alert opening a case; they are audited.

## The 16 rules

Wazuh level, MITRE technique, volume and false-positive notes are the catalogue's own, from the owner's read-only 30 to
90 day aggregation of the live manager. The source event is the one the Wazuh ruleset names for the rule. `rule-catalogue verify`
reads the real definition from the manager and is the check on both.

Each rule's fixture is `apps/api/tests/modules/soar/test_rule_catalogue_fixtures.py::test_rule_fixture[<id>]`. It uses
synthetic agents and documentation addresses. It proves: disabled, the alert stays an observation; enabled, the case opens
once at the stated severity, with the stated key; a repeat joins it; a class B burst below threshold stays pending.

### 92213: Executable file dropped in a folder commonly used by malware (Sysmon 11)

| | |
|---|---|
| Source event | Sysmon event 11 (file created) |
| Class, entity | A, endpoint |
| Wazuh level, MITRE | 15, T1105 |
| Case severity | critical |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `malware-staging|agent:<id>` |
| False positives | Very high on a developer workstation: 102,534 hits in 30 days on one agent, 95% from `node.exe` build output. |
| Precondition | **Tune first.** `deploy/catalogue/wazuh-92213-tuning.xml` (child rule 100210, level 3, `node.exe` `.js`/`.map` in developer Temp build caches only) is proposed and **not installed**. Enabling 92213 before it would open a critical case from build noise. |
| Fixture | `[92213]` |
| Owner approval | Approved 2026-12-08 (owner directive). Activation waits for the tuning rule to be installed on the manager: stage 1 keeps it inactive |

### 92214: Suspicious file created by a Microsoft Office process (Sysmon 11)

| | |
|---|---|
| Source event | Sysmon event 11 |
| Class, entity | A, endpoint |
| Wazuh level, MITRE | 15, T1027 |
| Case severity | critical |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `office-dropper|agent:<id>` |
| False positives | 106 in 30 days on one agent. No specific benign source recorded; review those events before approval. |
| Fixture | `[92214]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 92058: Application Compatibility Database launched (persistence)

| | |
|---|---|
| Source event | Windows process creation (Sysmon) |
| Class, entity | A, endpoint |
| Wazuh level, MITRE | 12, T1546.011 |
| Case severity | high |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `persistence-appcompat|agent:<id>` |
| False positives | 166 in 30 days on one agent. No benign source recorded; review before approval. |
| Fixture | `[92058]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 92041: Value added to a registry key has a Base64-like pattern

| | |
|---|---|
| Source event | Sysmon registry value set |
| Class, entity | A, endpoint |
| Wazuh level, MITRE | 10, T1027 / T1112 |
| Case severity | high |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `registry-obfuscation|agent:<id>` |
| False positives | 625 in 30 days on one agent; Base64 values are common in legitimate software settings. Review before approval. |
| Fixture | `[92041]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 92219: Possible DLL search-order hijack: DLL created in the Windows root folder

| | |
|---|---|
| Source event | Sysmon event 11 (child of 92217) |
| Class, entity | A, endpoint |
| Wazuh level, MITRE | 6, T1574.001 / T1574.002 |
| Case severity | high (overrides level 6) |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `windows-root-drop|agent:<id>` (shared with 92217, so both feed one case) |
| False positives | `C:\Windows\SoftwareDistribution` update activity is a known benign source; suppress per agent if confirmed. 194 in 30 days. |
| Fixture | `[92219]` |
| Owner approval | Approved 2026-12-08 (owner directive), including the severity override |

### 92217: Executable dropped in the Windows root folder

| | |
|---|---|
| Source event | Sysmon event 11 |
| Class, entity | B, endpoint |
| Threshold | 3 in 60 min |
| Wazuh level, MITRE | 6, T1570 |
| Case severity | medium (only at the threshold) |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `windows-root-drop|agent:<id>` |
| False positives | 290 in 30 days on one agent; the threshold keeps single events as alerts. |
| Fixture | `[92217]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 92007: Possible tampering with Windows Defender configuration by a PowerShell command

| | |
|---|---|
| Source event | Windows process creation with a PowerShell command line (Sysmon) |
| Class, entity | A, endpoint |
| Wazuh level, MITRE | 3, T1562 (impair defenses) |
| Case severity | high (overrides level 3) |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `defense-evasion|agent:<id>` (shared with 60112) |
| False positives | Administrators script Defender settings legitimately; 266 in 30 days on one agent. The case is triaged, never auto-contained. |
| Fixture | `[92007]` |
| Owner approval | Approved 2026-12-08 (owner directive), including the severity override |

### 60112: Windows audit policy changed

| | |
|---|---|
| Source event | Windows Security event log (audit policy change) |
| Class, entity | B, endpoint |
| Threshold | 5 in 15 min |
| Wazuh level, MITRE | 8, T1562.002 |
| Case severity | high, only for a burst (overrides level 8) |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `defense-evasion|agent:<id>` |
| False positives | 10,385 in 30 days on two days only (bursts) on one agent: a burst is one case. |
| Fixture | `[60112]` |
| Owner approval | Approved 2026-12-08 (owner directive), including the severity override |

### 60204: Multiple Windows logon failures (Wazuh composite, same field within 240 s)

| | |
|---|---|
| Source event | Windows Security logon failures, composite rule |
| Class, entity | A, endpoint |
| Wazuh level, MITRE | 10, T1110 |
| Case severity | high |
| Time windows | correlate 720 min, reopen 1440 min |
| Dedup key | `windows-bruteforce|agent:<id>` (shared with 60115 and 60122) |
| False positives | 2 in 90 days. Low volume; no benign source recorded. |
| Fixture | `[60204]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 60115: User account locked out (multiple logon errors)

| | |
|---|---|
| Source event | Windows Security account lockout |
| Class, entity | A, endpoint |
| Wazuh level, MITRE | 9, T1110 / T1531 |
| Case severity | high (overrides level 9) |
| Time windows | correlate 720 min, reopen 1440 min |
| Dedup key | `windows-bruteforce|agent:<id>` |
| False positives | 25 in 90 days. A lockout is the visible result of password guessing; a user mistyping a password also locks an account. |
| Fixture | `[60115]` |
| Owner approval | Approved 2026-12-08 (owner directive), including the severity override |

### 60122: Windows logon failure: unknown user or bad password

| | |
|---|---|
| Source event | Windows Security logon failure |
| Class, entity | B, endpoint |
| Threshold | 10 in 10 min |
| Wazuh level, MITRE | 5, T1531 (as recorded in the catalogue) |
| Case severity | medium, only at the threshold |
| Time windows | correlate 720 min, reopen 1440 min |
| Dedup key | `windows-bruteforce|agent:<id>` |
| False positives | 513 in 30 days on 6 agents, mostly two local users; only a burst qualifies. |
| Fixture | `[60122]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 92657: Successful remote logon (NTLM): possible pass-the-hash

| | |
|---|---|
| Source event | Windows Security successful network logon using NTLM |
| Class, entity | B, endpoint_user |
| Threshold | 3 in 60 min |
| Wazuh level, MITRE | 6, T1550.002 / T1078.002 |
| Case severity | high, only at the threshold (overrides level 6) |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `lateral-movement|agent:<id>|user:<account>` |
| False positives | 6 in 90 days. Single NTLM logons are normal and stay alerts. |
| Fixture | `[92657]` (uses an account name, as the entity needs one) |
| Owner approval | Approved 2026-12-08 (owner directive), including the severity override |

### 92029: PowerShell executed a script from a suspicious location

| | |
|---|---|
| Source event | Windows process creation with a PowerShell command line (Sysmon) |
| Class, entity | B, endpoint |
| Threshold | 3 in 60 min |
| Wazuh level, MITRE | 6, T1059.001 |
| Case severity | medium, only at the threshold |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `suspicious-powershell|agent:<id>` (shared with 92201) |
| False positives | 198 in 30 days on one agent. No benign source recorded. |
| Fixture | `[92029]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 92201: A process created a new scripting file under Windows Temp or user data

| | |
|---|---|
| Source event | Sysmon event 11 (child of 92200) |
| Class, entity | B, endpoint |
| Threshold | 5 in 60 min |
| Wazuh level, MITRE | 9, T1105 / T1059 |
| Case severity | medium, only at the threshold |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `suspicious-powershell|agent:<id>` |
| False positives | 79 in 30 days. The parent rule 92200 (474,683 events, `node.exe`) stays alert-only and is not in the catalogue. |
| Fixture | `[92201]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 61138: New Windows service created

| | |
|---|---|
| Source event | Windows service installed (System / Security event log) |
| Class, entity | B, endpoint |
| Threshold | 3 in 60 min |
| Wazuh level, MITRE | 5, T1543.003 |
| Case severity | medium, only at the threshold |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `service-persistence|agent:<id>` |
| False positives | 314 in 30 days on 6 agents: software updates create services. |
| Fixture | `[61138]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

### 550: File integrity: checksum of a monitored file changed

| | |
|---|---|
| Source event | Wazuh syscheck (file integrity monitoring) |
| Class, entity | B, endpoint |
| Threshold | 5 in 60 min |
| Wazuh level, MITRE | 7, T1565.001 |
| Case severity | medium, only at the threshold |
| Time windows | correlate 1440 min, reopen 4320 min |
| Dedup key | `file-integrity|agent:<id>` |
| False positives | 190 in 30 days on 3 agents. Depends on which paths are monitored; review before approval. |
| Fixture | `[550]` |
| Owner approval | Approved 2026-12-08 (owner directive) |

## Owner sign-off

Approval is recorded per rule or per group, with the SHA-256 of the file approved. Approval does not activate a rule: the
import does, and every imported row carries its verification reference (the manager rule file and the first 16
characters of the approved file's SHA-256).

| Rule(s) | Approved file SHA-256 | Approved by | Date |
|---|---|---|---|
| All 16 (catalogue content as in `approved-rule-catalogue.json`) | `c147e1db0e88308454af3a9419e07da28696e1955596a9e2c4d8df57fc793c35` | Owner (directive "Final approved product build phase") | 2026-12-08 |
| Stage 1 loading file (same content, 92213 inactive) | `753cdce5676e17a805aa859dff66aeb9debc61782d16fc735f9f9d7b6925b44e` | Prepared under the same approval | 2026-12-08 |

**Offline evidence check (2026-12-08).** For all 16 rules, the catalogue's level, MITRE technique, class, entity and case
severity agree with this register (no discrepancy). The rule ids and levels have NOT been re-checked against the installed
ruleset in this phase: no server was contacted. Step 1 of the loading procedure is that check.
