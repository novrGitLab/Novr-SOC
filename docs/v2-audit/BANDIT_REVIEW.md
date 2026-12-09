# Static-analysis review: Bandit findings (V2 closeout, Workstream 2C)

Scope: the 86 findings of the Bandit 1.7.10 run (Python 3.12) recorded in the verification phase: 81 × B608, 3 × B310, 1 × B314, 1 × B324.
Rule: no blanket suppression. CI still runs `python -m bandit -r apps/api/app services/edge -ll -q` unchanged; `-s B608` was **not** added.

**Status: re-scanned on 2026-12-06 under Python 3.12.10 with Bandit 1.7.10: exit 0, 0 findings, 0 errors.** Re-run with `--ignore-nosec` it reports 81 (77 B608, 3 B310, 1 B314), so every suppression covers a real finding and none is decorative (checked by script: no `nosec` line lies outside a finding's line range). Original text: This pass allowed no scan, test or build. Each change was checked by parsing the file and, for comment-only
changes, by comparing the AST before and after (identical). The expected result of the CI step is zero reported findings; that is **unverified** until it is run:

```powershell
python -m bandit -r apps/api/app services/edge -ll -q
```

Method: for every B608 site the interpolated names were traced to their definition. A value is never interpolated. Where an identifier was
dynamic, an allow-list was added in code first. `# nosec B608  # reason` sits on the **last line** of the flagged expression, outside any
string (a comment inside a SQL string would be part of the SQL). Line numbers below are those of the scan, before these edits.

## B608: possible SQL injection through string-built queries (81)

| # | Site (scan line) | Disposition | Reason |
|---|---|---|---|
| 1 | `apps/api/app/assets/reconcile.py:144` | Fixed in code | The literal list of identifier kinds interpolated into the SQL became a bound, expanding parameter (`kind IN :kinds`). No suppression. |
| 2 | `apps/api/app/modules/admin/__init__.py:174` | Allow-list added in code, then justified suppression | Column names come from the request model's field set (`_ORG_EDITABLE` / `_ASSET_EDITABLE`, derived from the Pydantic model); a key outside it is ignored. Values are bound. |
| 3 | `apps/api/app/modules/admin/__init__.py:466` | Justified suppression | Interpolates module-level constants only (`_EXPORT_COLS`); values are bound. |
| 4 | `apps/api/app/modules/admin/__init__.py:491` | Justified suppression | Interpolates module-level constants only (`_EXPORT_COLS`); values are bound. |
| 5 | `apps/api/app/modules/admin/__init__.py:525` | Justified suppression | Interpolates module-level constants only (`_EXPORT_COLS`); values are bound. |
| 6 | `apps/api/app/modules/assets/__init__.py:62` | Justified suppression | Interpolates module-level constants only (`OPEN_FINDING`); values are bound. |
| 7 | `apps/api/app/modules/assets/__init__.py:481` | Allow-list added in code, then justified suppression | Column names come from the request model's field set (`_ORG_EDITABLE` / `_ASSET_EDITABLE`, derived from the Pydantic model); a key outside it is ignored. Values are bound. |
| 8 | `apps/api/app/modules/chat/__init__.py:168` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 9 | `apps/api/app/modules/chat/__init__.py:179` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 10 | `apps/api/app/modules/chat/__init__.py:182` | Justified suppression | `merged()` returns a fixed SQL constant; the CVE ids are a bound array. |
| 11 | `apps/api/app/modules/chat/__init__.py:197` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 12 | `apps/api/app/modules/chat/__init__.py:204` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 13 | `apps/api/app/modules/command/__init__.py:182` | Justified suppression | `v.sql`, the search/severity/status/time expressions and the ORDER BY come from the fixed `VIEWS` table and `SEV_RANK`; only values are bound. |
| 14 | `apps/api/app/modules/insights/__init__.py:68` | Justified suppression | Interpolates module-level constants only (`_IND_COLS`); values are bound. |
| 15 | `apps/api/app/modules/insights/__init__.py:84` | Justified suppression | Interpolates module-level constants only (); values are bound. |
| 16 | `apps/api/app/modules/insights/__init__.py:120` | Justified suppression | Interpolates module-level constants only (`_IND_COLS`); values are bound. |
| 17 | `apps/api/app/modules/insights/__init__.py:233` | Justified suppression | Interpolates module-level constants only (`_IND_COLS`); values are bound. |
| 18 | `apps/api/app/modules/insights/__init__.py:438` | Restructured, no suppression needed | The 60-line query is now a constant (`_CVE_LIST_TAIL`) joined to the fixed `_cve_merged()` text on one line; `q` is a bound parameter. Bandit no longer reports it. |
| 19 | `apps/api/app/modules/insights/__init__.py:439` | Restructured, no suppression needed | The 60-line query is now a constant (`_CVE_LIST_TAIL`) joined to the fixed `_cve_merged()` text on one line; `q` is a bound parameter. Bandit no longer reports it. |
| 20 | `apps/api/app/modules/insights/__init__.py:483` | Justified suppression | Interpolates module-level constants only (`_IND_COLS`); values are bound. |
| 21 | `apps/api/app/modules/install/__init__.py:52` | Justified suppression | The only interpolated text is the fixed suffix ` FOR UPDATE`, chosen by a boolean; the token hash is bound. |
| 22 | `apps/api/app/modules/log_sources/__init__.py:58` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 23 | `apps/api/app/modules/log_sources/__init__.py:114` | Justified suppression | `cond` is `' AND '.join(...)` over fixed clause strings appended in the function (each uses a named bind parameter); user values are only ever bound. |
| 24 | `apps/api/app/modules/nhai/__init__.py:65` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 25 | `apps/api/app/modules/nhai/__init__.py:79` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 26 | `apps/api/app/modules/nhai/__init__.py:84` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 27 | `apps/api/app/modules/nhai/__init__.py:104` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 28 | `apps/api/app/modules/nhai/__init__.py:110` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 29 | `apps/api/app/modules/nhai/__init__.py:180` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 30 | `apps/api/app/modules/nhai/__init__.py:188` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 31 | `apps/api/app/modules/nhai/__init__.py:208` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 32 | `apps/api/app/modules/posture/__init__.py:70` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 33 | `apps/api/app/modules/posture/__init__.py:121` | Justified suppression | `_weeks(conn, sql)`: `sql` is a string literal at every call site (two), never user input. |
| 34 | `apps/api/app/modules/posture/__init__.py:146` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 35 | `apps/api/app/modules/posture/__init__.py:187` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 36 | `apps/api/app/modules/posture/__init__.py:195` | Fixed in code | The string had a pointless `f` prefix and no placeholder; removed, so it is a plain literal (not a dynamic query). No suppression. |
| 37 | `apps/api/app/modules/posture/__init__.py:206` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 38 | `apps/api/app/modules/posture/__init__.py:276` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 39 | `apps/api/app/modules/posture/__init__.py:303` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 40 | `apps/api/app/modules/presence/__init__.py:39` | Justified suppression | `ONLINE_MINUTES` is an integer constant. |
| 41 | `apps/api/app/modules/reports/__init__.py:168` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 42 | `apps/api/app/modules/reports/__init__.py:169` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 43 | `apps/api/app/modules/reports/__init__.py:173` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 44 | `apps/api/app/modules/reports/__init__.py:184` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 45 | `apps/api/app/modules/reports/__init__.py:244` | Justified suppression | Interpolates module-level constants only (`OPEN`); values are bound. |
| 46 | `apps/api/app/modules/reports/__init__.py:325` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 47 | `apps/api/app/modules/reports/__init__.py:333` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 48 | `apps/api/app/modules/reports/__init__.py:355` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 49 | `apps/api/app/modules/reports/__init__.py:362` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 50 | `apps/api/app/modules/reports/__init__.py:372` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 51 | `apps/api/app/modules/soar/__init__.py:128` | Justified suppression | Interpolates module-level constants only (`_PB_SQL`); values are bound. |
| 52 | `apps/api/app/modules/soar/__init__.py:526` | Allow-list added in code, then justified suppression | `_step` accepts only the columns in `_STEP_EXTRA` (`receipt`) and raises otherwise. Values are bound. |
| 53 | `apps/api/app/modules/soc/__init__.py:217` | Justified suppression | `cond` is `' AND '.join(...)` over fixed clause strings appended in the function (each uses a named bind parameter); user values are only ever bound. |
| 54 | `apps/api/app/modules/soc/__init__.py:218` | Justified suppression | `cond` is `' AND '.join(...)` over fixed clause strings appended in the function (each uses a named bind parameter); user values are only ever bound. |
| 55 | `apps/api/app/modules/soc/__init__.py:223` | Justified suppression | Interpolates module-level constants only (`_ALERT_COLS`); values are bound. |
| 56 | `apps/api/app/modules/soc/__init__.py:346` | Justified suppression | `cond` is `' AND '.join(...)` over fixed clause strings appended in the function (each uses a named bind parameter); user values are only ever bound. |
| 57 | `apps/api/app/modules/soc/__init__.py:347` | Justified suppression | `cond` is `' AND '.join(...)` over fixed clause strings appended in the function (each uses a named bind parameter); user values are only ever bound. |
| 58 | `apps/api/app/modules/soc/__init__.py:352` | Justified suppression | Interpolates module-level constants only (`_CASE_COLS`); values are bound. |
| 59 | `apps/api/app/modules/soc/__init__.py:356` | Justified suppression | Interpolates module-level constants only (`_ALERT_COLS`); values are bound. |
| 60 | `apps/api/app/modules/vault/__init__.py:64` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 61 | `apps/api/app/modules/vault/__init__.py:83` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 62 | `apps/api/app/modules/vault/__init__.py:112` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 63 | `apps/api/app/modules/vault/__init__.py:133` | Justified suppression | Interpolates module-level constants only (`_COLS`); values are bound. |
| 64 | `apps/api/app/modules/vms/__init__.py:363` | Justified suppression | `cond` is `' AND '.join(...)` over fixed clause strings appended in the function (each uses a named bind parameter); user values are only ever bound. |
| 65 | `apps/api/app/modules/vms/__init__.py:392` | Allow-list added in code, then justified suppression | `counts(col)` raises unless `col` is one of `priority`, `severity`, `status`; every caller passes a literal. |
| 66 | `apps/api/app/modules/vms/__init__.py:688` | Justified suppression | `merged()` returns a fixed SQL constant; the CVE ids are a bound array. |
| 67 | `apps/api/app/modules/vms/__init__.py:777` | Justified suppression | `open_` is a fixed constant clause defined a few lines above. |
| 68 | `apps/api/app/modules/vms/__init__.py:778` | Justified suppression | `open_` is a fixed constant clause defined a few lines above. |
| 69 | `apps/api/app/modules/vms/__init__.py:779` | Justified suppression | `open_` is a fixed constant clause defined a few lines above. |
| 70 | `apps/api/app/modules/vms/__init__.py:781` | Justified suppression | `open_` is a fixed constant clause defined a few lines above. |
| 71 | `apps/api/app/modules/vms/__init__.py:784` | Justified suppression | `open_` is a fixed constant clause defined a few lines above. |
| 72 | `apps/api/app/nhai/evidence.py:148` | Justified suppression | `merged()` returns a fixed SQL constant; the CVE ids are a bound array. |
| 73 | `apps/api/app/nhai/posture.py:38` | Justified suppression | Interpolates module-level constants only (`OPEN_FINDING`); values are bound. |
| 74 | `apps/api/app/nhai/posture.py:39` | Justified suppression | Interpolates module-level constants only (`OPEN_FINDING`); values are bound. |
| 75 | `apps/api/app/nhai/posture.py:40` | Justified suppression | Interpolates module-level constants only (`OPEN_FINDING`); values are bound. |
| 76 | `apps/api/app/nhai/posture.py:43` | Justified suppression | Interpolates module-level constants only (`OPEN_FINDING`); values are bound. |
| 77 | `apps/api/app/routers/tenant.py:40` | Justified suppression | Interpolates module-level constants only (`_SITE_COLS`); values are bound. |
| 78 | `apps/api/app/routers/tenant.py:47` | Justified suppression | Interpolates module-level constants only (`_SITE_COLS`); values are bound. |
| 79 | `apps/api/app/routers/tenant.py:59` | Justified suppression | Interpolates module-level constants only (`_SITE_COLS`); values are bound. |
| 80 | `apps/api/app/routers/tenant.py:93` | Justified suppression | `cond` is `' AND '.join(...)` over fixed clause strings appended in the function (each uses a named bind parameter); user values are only ever bound. |
| 81 | `apps/api/app/routers/tenant.py:94` | Justified suppression | `cond` is `' AND '.join(...)` over fixed clause strings appended in the function (each uses a named bind parameter); user values are only ever bound. |

## B310, B314, B324 (5)

| Test | Site (scan line) | Disposition | Reason |
|---|---|---|---|
| B314 | `apps/api/app/protection/engine.py:38` | Justified suppression | `parse_dmarc` refuses any `<!DOCTYPE` or `<!ENTITY` first, so there is no entity expansion; `defusedxml` is not a dependency and was not added. |
| B324 | `services/edge/forwarder/novrsoc_forwarder/core.py:69` | Fixed in code | `hashlib.sha1(..., usedforsecurity=False)`: the value is a content id for alerts that lack one, not a security digest. Needs Python 3.9 or newer (Server 1 runs 3.9). |
| B310 | `services/edge/response_bridge/novrsoc_bridge/wazuh.py:30` | Justified suppression | `__init__` exits unless `wazuh.url` starts with `https://`; the URL is operator configuration, not request input. |
| B310 | `services/edge/threat_intel/novrsoc_ti/taxii.py:42` | Justified suppression | The scheme is checked immediately above: https, or loopback http only when `allow_http` is set for tests. |
| B310 | `services/edge/threat_intel/tests/test_taxii.py:59` | Justified suppression | The scheme is checked immediately above: https, or loopback http only when `allow_http` is set for tests. |

## Behaviour changes made while resolving findings

- `assets/reconcile.py`: the strong-identifier list is now a bound parameter. Same rows returned.
- `PATCH /organizations/{id}` and `PATCH /assets/{id}`: only fields of the request model are written (they already were, because the body is validated; the allow-list makes it structural).
- `modules/soar` `_step`: an unknown extra column now raises `ValueError` instead of being written. The only caller passes `receipt`.
- `modules/vms` `counts`: raises on an unlisted column. Callers pass `priority`, `severity` or `status`.
- `modules/insights` `list_cves`: the query text is identical; only the Python that assembles it changed.

## Not resolved

None is knowingly left open. Anything the CI scan still reports must be treated as a new finding and reviewed on its own, not suppressed.
