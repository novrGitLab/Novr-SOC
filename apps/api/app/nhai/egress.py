"""Outbound-data controls for NHAAI (NOVR INTELLIGENCE). NVIDIA is the only inference provider, so EVERY AI request goes through this module.

The approved evidence categories (DEFAULT_APPROVED_REF_TYPES) are alerts, indicators and threat intelligence, vulnerability findings,
asset metadata, posture summaries and chat questions. Each organization can only NARROW what is sent (ai_org_controls: switch AI off,
or block evidence types); nothing widens the platform's list except NOVRSOC_NHAI_EXTERNAL_ALLOWED_REF_TYPES set by the operator.
Passwords, API keys, device credentials, private keys and raw secrets are never sent: credential, session and identity reference
types are never allowed, excerpts are redacted, and an excerpt that still carries a secret marker is dropped.

Rules applied to each evidence item, in order:
  1. Its reference type must be on the approved allow-list (an empty list denies everything).
  2. Reference types that name credentials, sessions or identities are never sent, even if listed.
  3. The excerpt is redacted (app/core/redact.py). If redaction fails the item is dropped.
  4. Personal and account identifiers that redaction does not cover are masked: e-mail addresses, JWTs, cloud and
     source-host access tokens, and payment card numbers (Luhn-checked). IP addresses, host names and file hashes are
     KEPT on purpose: they are the evidence an analysis cites. Whether they may leave is part of DEC-2.
  5. If the redacted excerpt still contains a secret marker (password, private key, token), the item is dropped.
  6. Excerpts are truncated to a fixed budget and the item count is capped.

Citation identifiers are kept unchanged, so a citation in the model's answer still resolves to the evidence the analyst
can see. The report records only counts and reference types, never content.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from novrsoc_contracts.v1.nhai import ContextBundle, EvidenceItem

from app.core.redact import redact_string

# The evidence categories approved for NVIDIA (the operator can replace this list; an organization can only remove from it).
DEFAULT_APPROVED_REF_TYPES = frozenset({
    "alert", "alert_log", "correlation", "observables",                       # alerts
    "ti_match", "ti_matches", "cve_intel", "actor_links",                     # indicators and threat intelligence
    "vms_finding", "vms_findings", "remediation_task",                        # vulnerability findings
    "asset", "assets", "asset_identifiers", "asset_services",                 # asset metadata
    "organization_summary", "analysis_scope",                                 # posture
    "chat_question",                                                          # chat
})

# Never sent to an external provider, whatever the allow-list says.
NEVER_EXTERNAL_REF_TYPES = frozenset({"user", "credential", "session", "secret", "identity", "api_key", "vault"})
SECRET_MARKERS = re.compile(
    r"(password|passwd|pwd=|private[ _-]?key|BEGIN [A-Z ]*PRIVATE KEY|api[_-]?key|access[_-]?token|bearer\s+[A-Za-z0-9._-]{8,})",
    re.IGNORECASE)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}\b")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
TOKEN_ID = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b")
CARD_CANDIDATE = re.compile(r"(?<![\d-])(?:\d[ -]?){13,19}(?![\d-])")
DEFAULT_MAX_ITEMS = 40
DEFAULT_MAX_EXCERPT_CHARS = 1000


@dataclass(frozen=True)
class EgressPolicy:
    allowed_ref_types: frozenset[str] = frozenset()
    max_items: int = DEFAULT_MAX_ITEMS
    max_excerpt_chars: int = DEFAULT_MAX_EXCERPT_CHARS

    @property
    def allows_anything(self) -> bool:
        return bool(self.allowed_ref_types - NEVER_EXTERNAL_REF_TYPES)


@dataclass
class EgressReport:
    sent: int = 0
    dropped_not_allowed: int = 0
    dropped_never_external: int = 0
    dropped_redaction_failed: int = 0
    dropped_secret_marker: int = 0
    dropped_over_limit: int = 0
    identifiers_masked: int = 0
    excerpts_truncated: int = 0
    sent_ref_types: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


def _luhn(digits: str) -> bool:
    total, flip = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if flip:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        flip = not flip
    return total % 10 == 0


def mask_identifiers(text: str) -> tuple[str, int]:
    """Mask e-mail addresses, JWTs, access-token identifiers and Luhn-valid card numbers. Returns (text, how many)."""
    count = 0

    def sub(label: str):
        def repl(_m):
            nonlocal count
            count += 1
            return f"[{label}]"
        return repl

    text = EMAIL.sub(sub("EMAIL"), text)
    text = JWT.sub(sub("TOKEN"), text)
    text = TOKEN_ID.sub(sub("TOKEN"), text)

    def card(m):
        nonlocal count
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if 13 <= len(digits) <= 19 and _luhn(digits):
            count += 1
            return "[CARD]" + raw[len(raw.rstrip(" -")):]      # keep the separator the pattern swallowed
        return raw
    return CARD_CANDIDATE.sub(card, text), count


def policy_from_settings(settings, org_blocked_ref_types=()) -> EgressPolicy:
    raw = getattr(settings, "nhai_external_allowed_ref_types", "") or ""
    allowed = frozenset(t.strip().lower() for t in raw.split(",") if t.strip()) or DEFAULT_APPROVED_REF_TYPES
    blocked = frozenset(str(t).strip().lower() for t in (org_blocked_ref_types or ()))
    return EgressPolicy(allowed_ref_types=allowed - blocked)


class ExternalProcessingDisabled(RuntimeError):
    """No evidence may be sent: the platform switch is off, the organization turned AI off, or no evidence type passes."""

    def __init__(self, code: str = "external_disabled"):
        super().__init__(code)
        self.code = code


def prepare_for_external(bundle: ContextBundle, settings, org_controls: dict | None = None) -> tuple[ContextBundle, EgressReport]:
    """THE ONLY sanctioned path from an investigation bundle to NVIDIA.

    It refuses (raises) when the platform switch (NOVRSOC_NHAI_EXTERNAL_PROVIDER_ENABLED) is off, when the organization turned AI
    off (`org_controls["ai_enabled"] is False`: code `ai_disabled_for_org`), or when no evidence type passes. Otherwise it filters,
    redacts and limits the bundle. It never sends an empty bundle: the job fails closed with `external_disabled`.
    """
    if not getattr(settings, "nhai_external_provider_enabled", False):
        raise ExternalProcessingDisabled("external_disabled")
    controls = org_controls or {}
    if controls.get("ai_enabled") is False:
        raise ExternalProcessingDisabled("ai_disabled_for_org")
    policy = policy_from_settings(settings, controls.get("blocked_ref_types") or ())
    if not policy.allows_anything:
        raise ExternalProcessingDisabled("external_disabled")
    filtered, report = filter_bundle(bundle, policy)
    if filtered is None:
        raise ExternalProcessingDisabled("external_disabled")
    return filtered, report


def filter_bundle(bundle: ContextBundle, policy: EgressPolicy) -> tuple[ContextBundle | None, EgressReport]:
    """The bundle to send to an external provider, or None when nothing may be sent (the job then fails closed)."""
    report = EgressReport()
    if not policy.allows_anything:
        report.dropped_not_allowed = len(bundle.evidence)
        return None, report

    kept: list[EvidenceItem] = []
    for item in bundle.evidence:
        ref_type = item.ref.type.lower()
        if ref_type in NEVER_EXTERNAL_REF_TYPES:
            report.dropped_never_external += 1
            continue
        if ref_type not in policy.allowed_ref_types:
            report.dropped_not_allowed += 1
            continue
        if len(kept) >= policy.max_items:
            report.dropped_over_limit += 1
            continue
        redacted = redact_string(item.excerpt)
        if redacted is None:
            report.dropped_redaction_failed += 1
            continue
        redacted, masked = mask_identifiers(redacted)
        report.identifiers_masked += masked
        if SECRET_MARKERS.search(redacted):
            report.dropped_secret_marker += 1
            continue
        if len(redacted) > policy.max_excerpt_chars:
            redacted = redacted[:policy.max_excerpt_chars]
            report.excerpts_truncated += 1
        kept.append(item.model_copy(update={"excerpt": redacted, "redacted": True}))
        report.sent_ref_types.append(ref_type)

    report.sent = len(kept)
    if not kept:
        return None, report
    return bundle.model_copy(update={"evidence": kept}), report
