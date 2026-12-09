"""Organisation-level NHAAI / NOVR INTELLIGENCE usage accounting (metering only, no token cap).

Every inference request (provider or Ollama) writes one row to novrsoc.ai_usage_events under the job's organisation
context (row-level security applies). Rows hold counts, model, latency and outcome only, never prompts or completions.

No token cap: the owner's decision (2026-12-08) is that AI usage has no daily or per-organisation token budget. Usage is
metered here and shown to administrators; operational safety stays with the queue, the per-job timeouts, the bounded
repair attempt and the provider's own rate limits. The outcome `budget_exhausted` stays readable for rows written by an
earlier release that had an optional cap; nothing writes it now.

Retention: `retention_ai_usage_days` (0 = keep). This module never deletes rows itself; see retention_plan().
"""
from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.engine import Connection

OUTCOMES = frozenset({"success", "rate_limited", "timeout", "auth_failed", "unavailable", "refused", "bad_response",
                      "budget_exhausted", "other"})


# The gateway reports its own vocabulary (ok / rejected / timeout / backend_error); the ledger and the provider error
# codes (connectors/inference_errors.py) use one shared vocabulary. Anything unknown is "other", never silently "success".
GATEWAY_OUTCOMES = {"ok": "success", "success": "success", "rejected": "refused", "timeout": "timeout", "backend_error": "unavailable"}


def normalise_outcome(outcome: str) -> str:
    mapped = GATEWAY_OUTCOMES.get(outcome, outcome)
    return mapped if mapped in OUTCOMES else "other"


def estimate_tokens(prompt_chars: int, max_output_tokens: int, chars_per_token: float = 3.0) -> int:
    """Upper-bound estimate of one request: the prompt at a conservative 3 characters per token, plus the longest answer."""
    return int(-(-max(0, prompt_chars) // chars_per_token)) + max(0, max_output_tokens)


def tokens_used_today(conn: Connection) -> int:
    """Tokens used by the current organisation today (UTC). RLS limits the sum to that organisation."""
    return int(conn.execute(text("""SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0)::bigint
                                    FROM novrsoc.ai_usage_events
                                    WHERE created_at >= (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')""")).scalar() or 0)


def record(conn: Connection, *, org_id: uuid.UUID, job_id: uuid.UUID | None, provider: str, model: str,
           prompt_tokens: int, completion_tokens: int, latency_ms: int | None, outcome: str) -> None:
    outcome = normalise_outcome(outcome)
    conn.execute(text("""INSERT INTO novrsoc.ai_usage_events (org_id, job_id, provider, model, prompt_tokens,
                                 completion_tokens, latency_ms, outcome)
                         VALUES (:o, :j, :p, :m, :pt, :ct, :l, :x)"""),
                 {"o": org_id, "j": job_id, "p": provider[:40], "m": model[:80], "pt": max(0, int(prompt_tokens or 0)),
                  "ct": max(0, int(completion_tokens or 0)), "l": None if latency_ms is None else max(0, int(latency_ms)),
                  "x": outcome})


def retention_plan(conn: Connection, retention_days: int) -> dict:
    """Dry run: how many usage rows older than the retention period exist. Deletes nothing (DEC-12 not approved)."""
    if retention_days <= 0:
        return {"enabled": False, "candidates": 0}
    count = conn.execute(text("""SELECT count(*) FROM novrsoc.ai_usage_events
                                 WHERE created_at < now() - make_interval(days => :d)"""), {"d": retention_days}).scalar()
    return {"enabled": True, "candidates": int(count or 0), "deleted": 0}
