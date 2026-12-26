"""Provider policy for NHAAI / NOVR INTELLIGENCE inference (NVIDIA only).

NVIDIA NIM is the only inference provider. There is no local model and no fallback provider: a request that NVIDIA cannot answer
fails with a fixed, normalised error code (app/connectors/inference_errors.py) and is reported, never retried elsewhere. This module
holds:

  * the registry of backends that exist: `nim` (NVIDIA, external, approved) and the development `test_adapter` (refused outside
    development and test). Any other name is refused (fail closed);
  * one bounded retry policy over the provider-neutral error codes;
  * a cost estimate that never invents a price.

It makes no network call and reads no secret. Evidence reaches NVIDIA only through egress.prepare_for_external.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Callable, Literal, TypeVar

from app.connectors.inference_errors import REFUSED, ProviderFailure, failure_from

T = TypeVar("T")
Kind = Literal["external", "development"]


@dataclass(frozen=True)
class ProviderInfo:
    name: str
    kind: Kind
    implemented: bool
    approved: bool          # a recorded management decision (external providers: DEC-1 and DEC-2)
    note: str


REGISTRY: dict[str, ProviderInfo] = {
    "nim": ProviderInfo("nim", "external", True, True,
                        "NVIDIA NIM (OpenAI-compatible, hosted). The only inference provider; outbound evidence is filtered and redacted."),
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
    failures: list[tuple[str, str]] = None    # (provider, code)

    def __post_init__(self) -> None:
        if self.failures is None:
            self.failures = []


def call_with_policy(primary: tuple[ProviderInfo, Callable[[], T]], *, retry: RetryPolicy = RetryPolicy(),
                     sleep: Callable[[float], None] = time.sleep,
                     on_failure: Callable[[str, str, int], None] | None = None) -> tuple[T, Outcome]:
    """Run the provider with bounded retries on retryable codes. There is no fallback: the last failure is raised.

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
    raise last from None


# ---- cost ------------------------------------------------------------------------------------------------------
# USD per one million tokens, (prompt, completion). Deliberately EMPTY until the contracted NVIDIA price is recorded here; a
# made-up number would be worse than none.
PRICE_PER_MILLION_USD: dict[str, tuple[Decimal, Decimal]] = {}


def estimate_cost_usd(provider: str, prompt_tokens: int, completion_tokens: int) -> Decimal | None:
    """Estimated cost of one request: 0 for the development adapter, None (unknown) for NVIDIA while no price is recorded."""
    info = REGISTRY.get(provider)
    if info is not None and info.kind == "development":
        return Decimal(0)
    price = PRICE_PER_MILLION_USD.get(provider)
    if price is None:
        return None
    return (price[0] * max(0, prompt_tokens) + price[1] * max(0, completion_tokens)) / Decimal(1_000_000)


# ---- a backend that applies the policy ---------------------------------------------------------------------------------
class PolicyBackend:
    """An `InferenceBackend` that runs NVIDIA under the retry policy. No fallback: when it cannot answer, the request fails.

    The model is chosen by the caller (the worker's per-capability router, checked by the gateway's allow-list) and is passed
    through unchanged: it is never swapped silently. `last_provider` / `last_model` say what answered the latest request, for the
    usage ledger.
    """

    def __init__(self, primary, primary_info: ProviderInfo, models: list[str], *, retry: RetryPolicy = RetryPolicy(),
                 sleep: Callable[[float], None] = time.sleep, on_failure: Callable[[str, str, int], None] | None = None):
        self.primary, self.primary_info, self.models = primary, primary_info, list(models)
        self.retry, self.sleep, self.on_failure = retry, sleep, on_failure
        self.last_provider, self.last_model = primary_info.name, self.models[0] if self.models else ""

    def generate(self, *, model, messages, max_tokens, temperature, timeout_seconds, json_schema=None):
        if model not in self.models:
            raise ProviderFailure(REFUSED)       # an unapproved model is refused, never replaced by another one

        def call():
            return self.primary.generate(model=model, messages=messages, max_tokens=max_tokens, temperature=temperature,
                                         timeout_seconds=timeout_seconds, json_schema=json_schema)

        gen, outcome = call_with_policy((self.primary_info, call), retry=self.retry, sleep=self.sleep, on_failure=self.on_failure)
        self.last_provider = outcome.provider
        self.last_model = gen.model
        return gen

    def available_models(self) -> list[str]:
        return list(self.models)

    def health(self):
        return self.primary.health()
