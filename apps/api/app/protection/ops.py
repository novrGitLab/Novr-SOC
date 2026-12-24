"""Email Security and Brand Protection operations shared by the API (on demand) and the connector worker (scheduled).
Everything runs inside the organization's own transaction (RLS). Unconfigured sources say so and create nothing."""
from __future__ import annotations

import json
import uuid

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.core.config import Settings
from app.protection import engine, live

RISK_TO_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "info"}


# ---------------------------------------------------------------- Brand Protection
def _owned_domains(conn: Connection) -> set[str]:
    rows = conn.execute(text("""SELECT value FROM novrsoc.brand_watch_subjects WHERE type = 'domain'
                                UNION SELECT domain::text FROM novrsoc.email_domains""")).all()
    return {r[0].lower() for r in rows}


def _ti_hits(conn: Connection, values: list[str]) -> dict[str, list[str]]:
    if not values:
        return {}
    out: dict[str, list[str]] = {}
    for r in conn.execute(text("""SELECT value, type, coalesce(source, '') AS source FROM novrsoc.ti_indicators
                                  WHERE value = ANY(:v) AND (valid_until IS NULL OR valid_until > now())"""), {"v": values}):
        out.setdefault(r.value, []).append(f"{r.type} listed{(' by ' + r.source) if r.source else ''}")
    return out


# Sources a subject type is searched through. A type with no connected source reports `source_unconfigured` honestly:
# a missing source is never an all-clear.
UNCONNECTED_SOURCES = {"executive": "identity_exposure", "social_account": "social_platform_search", "mobile_app": "app_store_search",
                       "code_repository_term": "code_host_search"}


def monitor_subject(conn: Connection, settings: Settings, org_id: uuid.UUID, subject) -> tuple[str, int, str]:
    """One monitoring run of a subject. Returns (outcome, new findings, source). See monitor() for per-source results."""
    outcome, new, source, _ = monitor(conn, settings, org_id, subject)
    return outcome, new, source


def monitor(conn: Connection, settings: Settings, org_id: uuid.UUID, subject) -> tuple[str, int, str, list[dict]]:
    """One monitoring run: (overall outcome, new findings, source, per-source results).

    Overall outcome: `completed` only when every lookup answered; `partial` when some failed but most answered; `failed`
    when most failed. Findings are LEADS (a similar registered name), never confirmed impersonation."""
    if subject.type in UNCONNECTED_SOURCES:
        src = UNCONNECTED_SOURCES[subject.type]
        return "source_unconfigured", 0, src, [{"source": src, "outcome": "source_unconfigured",
                                                "detail": "No connected source for this subject type in this release"}]
    source = settings.brand_resolver
    if source == "unconfigured":
        return "source_unconfigured", 0, source, [{"source": source, "outcome": "source_unconfigured", "detail": "NOVRSOC_BRAND_RESOLVER is not set"}]
    cands = dict(engine.lookalikes(subject.value))
    new = 0
    if source == "test_adapter":
        for cand, info in engine.resolve_test_adapter(list(cands)).items():
            new += _finding(conn, org_id, subject.id, "test_adapter", cand, f"https://{cand}/",
                            f"Registered lookalike of {subject.value} ({cands[cand]}){' with mail exchanger' if info.get('mx') else ''}",
                            "high" if info.get("mx") else "medium",
                            {**info, "technique": cands[cand], "adapter": "test_adapter (fixture, not live DNS)"})
        return "completed", new, source, [{"source": "test_adapter", "outcome": "completed", "detail": "fixture adapter, not live DNS"}]
    # rdap: registration of every candidate (bounded), then certificate transparency for the brand label
    owned = _owned_domains(conn)
    failures = 0
    checked = list(cands)[:60]
    ti = _ti_hits(conn, checked)
    for cand in checked:
        info = live.rdap(cand)
        if info["registered"] is None:
            failures += 1
            continue
        if not info["registered"]:
            continue
        mx: list[str] = []
        if settings.doh_url:
            try:
                mx = live._doh(settings.doh_url, cand, "MX")
            except live.LookupFailed:
                mx = []
        level, score, signals = live.risk(technique=cands[cand], age_days=info["age_days"], ti_hits=ti.get(cand, []), has_mx=bool(mx))
        new += _finding(conn, org_id, subject.id, "rdap", cand, f"https://{cand}/",
                        f"Registered lookalike of {subject.value} ({cands[cand]}): {level} risk"
                        + (f", registered {info['age_days']} day(s) ago" if info["age_days"] is not None else ""),
                        RISK_TO_SEV[level], {"technique": cands[cand], "rdap": info, "mx": mx[:5], "risk_score": score, "signals": signals})
    results = [{"source": "rdap", "outcome": "completed" if failures == 0 else "partial" if failures <= len(checked) // 2 else "failed",
                "detail": f"{len(checked) - failures} of {len(checked)} candidate lookups answered"}]
    label = subject.value.split(".")[0]
    if len(label) >= 4:
        try:
            for c in live.certificates(label, owned):
                level, score, signals = live.risk(technique="keyword", age_days=None, ti_hits=_ti_hits(conn, [c["name"]]).get(c["name"], []))
                new += _finding(conn, org_id, subject.id, "crtsh", c["name"], f"https://crt.sh/?id={c['crt_sh_id']}",
                                f"Certificate issued for {c['name']}, which contains the brand name '{label}'", RISK_TO_SEV[level],
                                {"certificate": c, "risk_score": score, "signals": signals})
            results.append({"source": "crtsh", "outcome": "completed", "detail": ""})
        except live.LookupFailed as e:
            failures += 1
            results.append({"source": "crtsh", "outcome": "source_unavailable", "detail": str(e)[:200]})
    bad = [r for r in results if r["outcome"] in ("failed", "source_unavailable")]
    outcome = "failed" if len(bad) == len(results) else "completed" if all(r["outcome"] == "completed" for r in results) else "partial"
    return outcome, new, source, results


def _finding(conn, org_id, subject_id, source, value, url, summary, severity, evidence) -> int:
    r = conn.execute(text("""INSERT INTO novrsoc.brand_findings (org_id, subject_id, source, value, url, summary, severity, evidence)
                             VALUES (:o, :s, :src, :v, :u, :sum, :sev, CAST(:e AS jsonb))
                             ON CONFLICT (org_id, subject_id, source, value) DO UPDATE SET evidence = EXCLUDED.evidence,
                               observed_at = now()
                             RETURNING (xmax = 0) AS inserted"""),
                     {"o": org_id, "s": subject_id, "src": source, "v": value[:200], "u": url[:2048], "sum": summary[:2000],
                      "sev": severity, "e": json.dumps(evidence, default=str)}).first()
    return 1 if r and r.inserted else 0


def record_run(conn: Connection, org_id: uuid.UUID, subject_id: uuid.UUID, source: str, outcome: str, new: int, results: list | None = None):
    return conn.execute(text("""INSERT INTO novrsoc.brand_monitoring_runs (org_id, subject_id, source, finished_at, outcome, new_findings, source_results)
                                VALUES (:o, :s, :src, now(), :out, :n, CAST(:r AS jsonb)) RETURNING *"""),
                        {"o": org_id, "s": subject_id, "src": source, "out": outcome, "n": new, "r": json.dumps(results or [])}).one()


# ---------------------------------------------------------------- Email Security
def check_email_domain(conn: Connection, settings: Settings, row) -> dict:
    """SPF / DKIM / DMARC / MX of one registered domain, stored on email_domains (auth_check, auth_score)."""
    if not settings.doh_url:
        raise live.LookupFailed("DNS-over-HTTPS is not configured (NOVRSOC_DOH_URL)")
    res = live.check_domain(settings.doh_url, str(row.domain))
    conn.execute(text("""UPDATE novrsoc.email_domains SET auth_check = CAST(:c AS jsonb), auth_checked_at = now(), auth_score = :s,
                         dmarc_policy = :p WHERE id = :i"""),
                 {"c": json.dumps(res), "s": res["score"], "p": res["dmarc"]["policy"] or "missing", "i": row.id})
    return res


def store_email_events(conn: Connection, org_id: uuid.UUID, connector, events: list[dict]) -> int:
    """Insert normalized provider events (idempotent per provider event id), each with an explainable risk."""
    domains = sorted({e["sender_domain"] for e in events if e["sender_domain"]} | {u["domain"] for e in events for u in e["urls"] if u["domain"]})
    ti = _ti_hits(conn, domains + [u["url"] for e in events for u in e["urls"]])
    new = 0
    for e in events:
        hits = ti.get(e["sender_domain"], []) + [h for u in e["urls"] for h in ti.get(u["domain"], []) + ti.get(u["url"], [])]
        signals = [{"id": "provider_detection", "label": f"Detected by the provider as {', '.join(e['categories'])}", "points": 30}]
        signals += [{"id": "threat_intel", "label": f"Threat intelligence: {h}", "points": 45} for h in hits[:5]]
        if e["action"] in ("allow", "flag"):
            signals.append({"id": "delivered", "label": "The message was delivered", "points": 15})
        score = sum(s["points"] for s in signals)
        risk = "critical" if score >= 80 else "high" if score >= 55 or hits else "medium" if score >= 30 else "low"
        ins = conn.execute(text("""INSERT INTO novrsoc.email_events (org_id, connector_id, provider, provider_event_id, message_id, sender,
                                     sender_domain, recipient, subject, received_at, source_ip, spf, dkim, dmarc, urls, categories, action,
                                     action_by, risk, risk_signals)
                                   VALUES (:o, :c, :p, :pid, :mid, :s, :sd, :r, :subj, :t, CAST(:ip AS inet), :spf, :dkim, :dmarc,
                                           CAST(:urls AS jsonb), :cats, :act, :by, :risk, CAST(:sig AS jsonb))
                                   ON CONFLICT (org_id, provider, provider_event_id) DO NOTHING RETURNING id"""),
                           {"o": org_id, "c": connector.id, "p": connector.provider, "pid": e["provider_event_id"], "mid": e["message_id"],
                            "s": e["sender"], "sd": e["sender_domain"], "r": e["recipient"], "subj": e["subject"],
                            "t": e["received_at"], "ip": _ip(e.get("source_ip")), "spf": e["spf"], "dkim": e["dkim"], "dmarc": e["dmarc"],
                            "urls": json.dumps(e["urls"]), "cats": e["categories"], "act": e["action"], "by": e["action_by"], "risk": risk,
                            "sig": json.dumps(signals)}).first()
        new += 1 if ins else 0
    return new


def _ip(v):
    import ipaddress
    try:
        return str(ipaddress.ip_address(v)) if v else None
    except ValueError:
        return None
