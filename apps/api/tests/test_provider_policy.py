"""Provider-neutral policy, outbound identifier masking and usage accounting rules (pure functions: no database, no network).

NOT YET RUN: written in the stabilisation pass, which allowed no test execution. Run with
    python -m pytest apps/api/tests/test_provider_policy.py -q
"""
from decimal import Decimal

import pytest

from app.connectors.base import ConnectorRejected, ConnectorTimeout, ConnectorUnavailable
from app.connectors.inference_errors import (AUTH_FAILED, BAD_RESPONSE, REFUSED, TIMEOUT, UNAVAILABLE, ProviderFailure,
                                             classify_exception, classify_http_status, failure_from)
from app.connectors.provider_policy import (REGISTRY, ProviderInfo, RetryPolicy, call_with_policy, estimate_cost_usd,
                                            fallback_allowed, require_usable)
from app.nhai import usage
from app.nhai.egress import mask_identifiers

LOCAL = REGISTRY["ollama"]
EXTERNAL = ProviderInfo("example_external", "external", True, True, "test double: not a registered provider")


def no_sleep(_s):
    pass


# ---- registry ------------------------------------------------------------------------------------------------------
def test_registry_holds_only_backends_that_exist():
    assert set(REGISTRY) == {"ollama", "nim", "test_adapter"}
    external = [i.name for i in REGISTRY.values() if i.kind == "external"]
    assert external == ["nim"]                                             # DEC-1: the one selected hosted provider, nothing else
    assert all(i.implemented for i in REGISTRY.values())


def test_require_usable_fails_closed():
    assert require_usable("ollama", "production").kind == "local"
    assert require_usable("test_adapter", "test").kind == "development"
    for name, env in (("test_adapter", "production"), ("test_adapter", "staging"), ("openai", "production"), ("", "test")):
        with pytest.raises(ProviderFailure) as e:
            require_usable(name, env)
        assert e.value.code == REFUSED


# ---- error normalisation -------------------------------------------------------------------------------------------
def test_connector_errors_map_to_fixed_codes():
    assert classify_exception(ConnectorTimeout("x")) == TIMEOUT
    assert classify_exception(ConnectorUnavailable("x")) == UNAVAILABLE
    assert classify_exception(ConnectorRejected("x")) == AUTH_FAILED
    assert classify_http_status(401) == AUTH_FAILED and classify_http_status(429) == "rate_limited" and classify_http_status(503) == UNAVAILABLE


def test_a_failure_never_carries_provider_text():
    f = failure_from(ConnectorUnavailable("secret-host.internal said: Authorization: Bearer abc123"))
    assert str(f) == UNAVAILABLE and "secret" not in f.user_message and "abc123" not in repr(f)


# ---- retry and fallback --------------------------------------------------------------------------------------------
def test_retry_policy_delays_are_exponential_and_capped():
    p = RetryPolicy(max_attempts=5, base_delay_seconds=1, max_delay_seconds=4)
    assert [p.delay(n) for n in (1, 2, 3, 4)] == [1, 2, 4, 4]


def test_retryable_failure_is_retried_then_succeeds():
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) < 2:
            raise ConnectorTimeout("slow")
        return "ok"
    result, outcome = call_with_policy((LOCAL, flaky), retry=RetryPolicy(max_attempts=3), sleep=no_sleep)
    assert result == "ok" and len(calls) == 2 and outcome.failures == [("ollama", TIMEOUT)] and not outcome.used_fallback


def test_a_non_retryable_failure_is_not_retried():
    calls = []

    def refused():
        calls.append(1)
        raise ProviderFailure(REFUSED)
    with pytest.raises(ProviderFailure) as e:
        call_with_policy((LOCAL, refused), retry=RetryPolicy(max_attempts=5), sleep=no_sleep)
    assert e.value.code == REFUSED and len(calls) == 1


def test_external_falls_back_to_local_on_provider_trouble():
    def down():
        raise ConnectorUnavailable("503")
    result, outcome = call_with_policy((EXTERNAL, down), fallback=(LOCAL, lambda: "local answer"),
                                       retry=RetryPolicy(max_attempts=2), sleep=no_sleep)
    assert result == "local answer" and outcome.used_fallback and outcome.provider == "ollama"
    assert [c for _, c in outcome.failures] == [UNAVAILABLE, UNAVAILABLE]


def test_content_failures_never_fall_back():
    def bad():
        raise ProviderFailure(BAD_RESPONSE)
    called = []
    with pytest.raises(ProviderFailure):
        call_with_policy((EXTERNAL, bad), fallback=(LOCAL, lambda: called.append(1)), sleep=no_sleep)
    assert called == []


def test_local_never_falls_back_to_external():
    assert fallback_allowed(EXTERNAL, LOCAL) is True
    assert fallback_allowed(LOCAL, EXTERNAL) is False
    assert fallback_allowed(LOCAL, LOCAL) is False
    called = []

    def down():
        raise ConnectorUnavailable("down")
    with pytest.raises(ProviderFailure):
        call_with_policy((LOCAL, down), fallback=(EXTERNAL, lambda: called.append(1)), retry=RetryPolicy(max_attempts=1), sleep=no_sleep)
    assert called == []


def test_failure_hook_receives_codes_only():
    seen = []

    def down():
        raise ConnectorUnavailable("host 10.1.2.3 refused: token=abc")
    with pytest.raises(ProviderFailure):
        call_with_policy((LOCAL, down), retry=RetryPolicy(max_attempts=2), sleep=no_sleep, on_failure=lambda p, c, n: seen.append((p, c, n)))
    assert seen == [("ollama", UNAVAILABLE, 1), ("ollama", UNAVAILABLE, 2)]


# ---- cost ----------------------------------------------------------------------------------------------------------
def test_cost_is_zero_locally_and_unknown_when_no_price_is_recorded():
    assert estimate_cost_usd("ollama", 1000, 500) == Decimal(0)
    assert estimate_cost_usd("some_external", 1000, 500) is None


# ---- usage accounting ----------------------------------------------------------------------------------------------
def test_gateway_outcomes_use_the_ledger_vocabulary():
    assert [usage.normalise_outcome(x) for x in ("ok", "rejected", "timeout", "backend_error", "auth_failed", "unheard_of")] == \
           ["success", "refused", "timeout", "unavailable", "auth_failed", "other"]
    assert all(usage.normalise_outcome(o) in usage.OUTCOMES for o in ("ok", "rejected", "timeout", "backend_error"))


def test_estimate_is_an_upper_bound():
    assert usage.estimate_tokens(0, 384) == 384
    assert usage.estimate_tokens(9000, 384) == 3000 + 384
    assert usage.estimate_tokens(10, 0) == 4                      # rounds up


# ---- outbound identifier masking -----------------------------------------------------------------------------------
def test_identifiers_are_masked_but_evidence_values_are_kept():
    text, n = mask_identifiers("user bob.smith@mail.example logged in from 10.0.0.5 host web-01 sha256 44d88612fea8a8f36de82e1278abb02f")
    assert "[EMAIL]" in text and "bob.smith" not in text and n == 1
    assert "10.0.0.5" in text and "web-01" in text and "44d88612fea8a8f36de82e1278abb02f" in text


def test_tokens_and_valid_cards_are_masked_and_other_numbers_are_not():
    t, n = mask_identifiers("key AKIA" "ABCDEFGHIJKLMNOP jwt eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4 card 4111 1111 1111 1111 next")
    assert t.count("[TOKEN]") == 2 and "[CARD] next" in t and n == 3
    t2, n2 = mask_identifiers("order 1234567890123 at 2026-12-06T10:00:00Z port 51820")          # 13 digits, not Luhn-valid
    assert n2 == 0 and t2.startswith("order 1234567890123")
