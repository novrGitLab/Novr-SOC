"""Provider-neutral policy for NHAAI / NOVR INTELLIGENCE inference backends.

This module holds the rules that do not depend on which model service answers, so an approved provider (DEC-1) plugs in
behind the existing `InferenceBackend` protocol (app/connectors/inference.py) without changing any caller:

  * a registry that says which backends exist, where they run (local, external, development) and whether they are
    approved. A name that is not registered, an external provider that is not implemented or not approved, and a
    development adapter in production are all refused (fail closed);
  * one retry/fallback policy over the provider-neutral error codes (app/connectors/inference_errors.py);
  * a cost estimate that never invents a price.

It makes no network call and reads no secret. The registry lists the backends that exist: local Ollama, NVIDIA NIM (the
provider selected under DEC-1; the adapter is app/connectors/nim.py) and the development test adapter. Listing NIM does not
let evidence leave: egress.prepare_for_external refuses until DEC-2 approves evidence categories.

Data-direction rule (enforced in `fallback_allowed`): a request may fall back from an external provider to a local one,
never from a local one to an external one. Falling back would otherwise send evidence out of the platform without the
egress filter (app/nhai/egress.py) and without DEC-2.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Callable, Literal, TypeVar

from app.connectors.inference_errors import (AUTH_FAILED, BAD_RESPONSE, REFUSED, UNAVAILABLE, ProviderFailure, failure_from)

T = TypeVar("T")
Kind = Literal["local", "external", "development"]


@dataclass(frozen=True)
class ProviderInfo:
    name: str
    kind: Kind
    implemented: bool
    approved: bool          # a recorded management decision (external providers: DEC-1 and DEC-2)
    note: str


REGISTRY: dict[str, ProviderInfo] = {
    "ollama": ProviderInfo("ollama", "local", True, True,
                           "Local inference on the private Server 3 host (mutual TLS and a bearer token). The existing fallback."),
    # DEC-1 (owner decision): NVIDIA NIM is the selected hosted provider. "approved" records that decision only. Nothing leaves
    # the platform until DEC-2 approves evidence categories: egress.prepare_for_external refuses while the allow-list is empty.
    "nim": ProviderInfo("nim", "external", True, True,
                        "NVIDIA NIM (OpenAI-compatible, hosted). Selected under DEC-1; outbound evidence gated by DEC-2."),
    "test_adapter": ProviderInfo("test_adapter", "development", True, False,
                                 "Deterministic adapter for development and tests. Not a model."),
}


def describe(name: str) -> ProviderInfo | None:
    return REGISTRY.get(name)


def require_usable(name: str, app_env: str) -> ProviderInfo:
    """The registry entry for `name`, or ProviderFailure(REFUSED). Never contacts the provider."""
    info = REGISTRY.get(name)
    if info is None or not info.implemented:
        raise ProviderFailure(REFUSED)
    if info.kind == "development" and app_env not in ("development", "test"):
        raise ProviderFailure(REFUSED)
    if info.kind == "external" and not info.approved:
        raise ProviderFailure(REFUSED)
    return info


def fallback_allowed(primary: ProviderInfo, fallback: ProviderInfo) -> bool:
    """Evidence may only move towards infrastructure the organisation already trusts: never local -> external."""
    if primary.name == fallback.name:
        return False
    if fallback.kind == "external":
        return False
    return fallback.kind == "local" and fallback.approved and fallback.implemented


# A fallback is for provider trouble. A refusal or an answer that failed validation is about the content: the same
# evidence is not offered to a second provider to see whether it answers differently.
FALLBACK_CODES = frozenset({"rate_limited", "timeout", UNAVAILABLE, AUTH_FAILED})
NEVER_FALLBACK_CODES = frozenset({REFUSED, BAD_RESPONSE})


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 2            # tries per provider (the first call counts)
    base_delay_seconds: float = 1.0
    max_delay_seconds: float = 8.0

    def delay(self, attempt: int) -> float:
        """Seconds to wait after failed attempt number `attempt` (1-based): exponential, capped."""
        return min(self.max_delay_seconds, self.base_delay_seconds * (2 ** (attempt - 1)))


@dataclass
class Outcome:
    """Which provider answered, and every normalised failure on the way (codes only, never provider text)."""
    provider: str
    used_fallback: bool = False
    failures: list[tuple[str, str]] = None    # (provider, code)

    def __post_init__(self) -> None:
        if self.failures is None:
            self.failures = []


def call_with_policy(primary: tuple[ProviderInfo, Callable[[], T]], *, fallback: tuple[ProviderInfo, Callable[[], T]] | None = None,
                     retry: RetryPolicy = RetryPolicy(), sleep: Callable[[float], None] = time.sleep,
                     on_failure: Callable[[str, str, int], None] | None = None) -> tuple[T, Outcome]:
    """Run the primary provider with bounded retries on retryable codes; fall back once, and only when allowed.

    `on_failure(provider, code, attempt)` is the hook for the usage ledger and the logs. It receives codes only.
    Raises the last ProviderFailure when nothing answered: its message is fixed text, never the provider's.
    """
    p_info, p_call = primary
    outcome = Outcome(provider=p_info.name)
    last: ProviderFailure | None = None
    for attempt in range(1, retry.max_attempts + 1):
        try:
            return p_call(), outcome
        except Exception as exc:                       # normalised below; raw provider text is dropped here
            last = failure_from(exc)
            outcome.failures.append((p_info.name, last.code))
            if on_failure:
                on_failure(p_info.name, last.code, attempt)
            if not last.retryable or attempt >= retry.max_attempts:
                break
            sleep(retry.delay(attempt))
    assert last is not None
    if fallback is not None and last.code in FALLBACK_CODES and last.code not in NEVER_FALLBACK_CODES \
            and fallback_allowed(p_info, fallback[0]):
        f_info, f_call = fallback
        try:
            result = f_call()
            return result, Outcome(provider=f_info.name, used_fallback=True, failures=outcome.failures)
        except Exception as exc:
            failure = failure_from(exc)
            outcome.failures.append((f_info.name, failure.code))
            if on_failure:
                on_failure(f_info.name, failure.code, 1)
            raise failure from None
    raise last from None


# ---- cost ------------------------------------------------------------------------------------------------------
# USD per one million tokens, (prompt, completion). Deliberately EMPTY: no external provider is approved, so no price is
# known. An adapter adds its own row together with its DEC-1 record; a made-up number here would be worse than none.
PRICE_PER_MILLION_USD: dict[str, tuple[Decimal, Decimal]] = {}


def estimate_cost_usd(provider: str, prompt_tokens: int, completion_tokens: int) -> Decimal | None:
    """Estimated cost of one request: 0 for a local provider, None (unknown) for an external one with no recorded price."""
    info = REGISTRY.get(provider)
    if info is not None and info.kind in ("local", "development"):
        return Decimal(0)
    price = PRICE_PER_MILLION_USD.get(provider)
    if price is None:
        return None
    return (price[0] * max(0, prompt_tokens) + price[1] * max(0, completion_tokens)) / Decimal(1_000_000)


# ---- a backend that applies the policy ---------------------------------------------------------------------------------
class PolicyBackend:
    """An `InferenceBackend` that runs a primary provider under the retry policy and, when allowed, falls back to a local one.

    The AI gateway sees one backend. `mode` is set by the worker per job: "external" tries the primary first (evidence has
    already been through egress.prepare_for_external), "local" uses the fallback only (the gate is closed, so nothing may
    leave). With no fallback configured, "local" fails closed with `refused`.
    `last_provider` / `last_model` say which provider actually answered the latest request, for the usage ledger.
    """

    def __init__(self, primary, primary_info: ProviderInfo, primary_model: str, *, fallback=None, fallback_info: ProviderInfo | None = None,
                 fallback_model: str = "", retry: RetryPolicy = RetryPolicy(), sleep: Callable[[float], None] = time.sleep,
                 on_failure: Callable[[str, str, int], None] | None = None, clock: Callable[[], float] = time.monotonic):
        self.primary, self.primary_info, self.primary_model = primary, primary_info, primary_model
        self.fallback, self.fallback_info, self.fallback_model = fallback, fallback_info, fallback_model
        self.retry, self.sleep, self.on_failure, self.clock = retry, sleep, on_failure, clock
        self.mode: Literal["external", "local"] = "external"
        self.last_provider, self.last_model = primary_info.name, primary_model

    @property
    def has_fallback(self) -> bool:
        return self.fallback is not None and self.fallback_info is not None

    def generate(self, *, model, messages, max_tokens, temperature, timeout_seconds, json_schema=None):
        started = self.clock()
        kw = dict(messages=messages, max_tokens=max_tokens, temperature=temperature, json_schema=json_schema)

        def fb():
            # the fallback gets what is left of the gateway's deadline (never less than 30 s)
            left = max(30.0, timeout_seconds - (self.clock() - started))
            return self.fallback.generate(model=self.fallback_model, timeout_seconds=left, **kw)

        if self.mode == "local":
            if not self.has_fallback:
                raise ProviderFailure(REFUSED)
            gen, outcome = call_with_policy((self.fallback_info, fb), retry=RetryPolicy(max_attempts=1), sleep=self.sleep, on_failure=self.on_failure)
        else:
            def primary_call():
                return self.primary.generate(model=self.primary_model, timeout_seconds=timeout_seconds, **kw)
            gen, outcome = call_with_policy((self.primary_info, primary_call),
                                            fallback=(self.fallback_info, fb) if self.has_fallback else None,
                                            retry=self.retry, sleep=self.sleep, on_failure=self.on_failure)
        self.last_provider = outcome.provider
        self.last_model = gen.model
        return gen

    def available_models(self) -> list[str]:
        return [self.primary_model]

    def health(self):
        return self.primary.health()
