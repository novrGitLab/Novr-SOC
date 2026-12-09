"""Provider-neutral error mapping for inference backends (NOVR INTELLIGENCE / NHAAI).

Any backend (Ollama today, an external provider after DEC-1) reports failures through these codes. Users and logs see
only the code and a fixed message. Provider messages, request bodies, headers and hostnames are never returned, because
they can contain customer evidence, account details or endpoint secrets.

Retryable codes: rate_limited, timeout, unavailable. Everything else fails the job without a retry.
The codes match the usage ledger outcomes (app/nhai/usage.py OUTCOMES) so usage and error reporting agree.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.connectors.base import ConnectorError

RATE_LIMITED = "rate_limited"
TIMEOUT = "timeout"
AUTH_FAILED = "auth_failed"
UNAVAILABLE = "unavailable"
REFUSED = "refused"
BAD_RESPONSE = "bad_response"
OTHER = "other"

RETRYABLE = frozenset({RATE_LIMITED, TIMEOUT, UNAVAILABLE})

SAFE_MESSAGES = {
    RATE_LIMITED: "The AI service is busy. The request will be retried.",
    TIMEOUT: "The AI service did not answer in time.",
    AUTH_FAILED: "The AI service rejected its configured credentials. An administrator must check the provider key.",
    UNAVAILABLE: "The AI service is unavailable.",
    REFUSED: "The AI service declined to answer this request.",
    BAD_RESPONSE: "The AI service returned an answer that did not pass validation.",
    OTHER: "The AI request failed.",
}


@dataclass(eq=False)          # not frozen: the interpreter sets __traceback__ / __cause__ on a raised exception
class ProviderFailure(ConnectorError):   # a ConnectorError, so the AI gateway handles it like any backend failure
    code: str

    @property
    def retryable(self) -> bool:
        return self.code in RETRYABLE

    @property
    def user_message(self) -> str:
        return SAFE_MESSAGES.get(self.code, SAFE_MESSAGES[OTHER])

    def __str__(self) -> str:  # never carries provider text
        return self.code


def classify_http_status(status: int) -> str:
    if status in (401, 403):
        return AUTH_FAILED
    if status == 429:
        return RATE_LIMITED
    if status in (408, 504):
        return TIMEOUT
    if status == 400 or status == 422:
        return BAD_RESPONSE
    if 500 <= status <= 599:
        return UNAVAILABLE
    return OTHER


def classify_exception(exc: BaseException) -> str:
    """Map a transport exception by type name, so this module does not import any HTTP client."""
    name = type(exc).__name__.lower()
    if "timeout" in name:
        return TIMEOUT
    if "rejected" in name or "unauthor" in name or "forbidden" in name:     # ConnectorRejected: the endpoint refused our credentials
        return AUTH_FAILED
    if "connect" in name or "network" in name or "remoteprotocol" in name:
        return UNAVAILABLE
    return OTHER


def failure_from(exc: BaseException) -> ProviderFailure:
    if isinstance(exc, ProviderFailure):
        return exc
    return ProviderFailure(classify_exception(exc))
