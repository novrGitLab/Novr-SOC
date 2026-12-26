"""NHAI readiness (NVIDIA only): the context budget, schema-constrained output reaching NVIDIA, the per-capability model router
and the diagnostics. Fake HTTP transports only; no real provider is contacted."""
import json
import uuid

import httpx
import pytest

from app.ai_gateway.core import Caller
from app.connectors.inference import ChatMessage, TestInferenceAdapter
from app.connectors.nim import NimBackend, NimConfig
from app.connectors.provider_policy import REGISTRY, PolicyBackend, RetryPolicy
from app.nhai import diagnose
from app.nhai.models import ModelPolicyError, build_router
from app.nhai.validate import output_schema
from app.nhai.worker import backend_for, gateway_for, nhai_budget
from novrsoc_contracts.v1.ai_gateway import Lane

MODEL = "nvidia/test-model-a"


def nim_backend(handler) -> PolicyBackend:
    nim = NimBackend(NimConfig("https://integrate.api.nvidia.com/v1", MODEL, "", 30.0), "k" * 40, transport=httpx.MockTransport(handler))
    return PolicyBackend(nim, REGISTRY["nim"], [MODEL], retry=RetryPolicy(max_attempts=1), sleep=lambda _s: None)


def test_the_default_budget_fits_and_a_small_window_does_not(settings):
    b = nhai_budget(settings)
    assert b["fits"] and b["context_tokens"] == 8192 and b["needed_tokens"] > 4096
    small = settings.model_copy(update={"nhai_backend": "nim", "nhai_context_tokens": 4096})
    assert nhai_budget(small)["fits"] is False
    with pytest.raises(SystemExit, match="NOVRSOC_NHAI_CONTEXT_TOKENS"):
        backend_for(small)                                                          # the worker refuses to start


def test_ollama_is_not_a_backend(settings):
    import typing
    from app.core.config import Settings
    assert set(typing.get_args(Settings.model_fields["nhai_backend"].annotation)) == {"unconfigured", "test_adapter", "nim"}
    assert set(REGISTRY) == {"nim", "test_adapter"}


def test_the_output_schema_reaches_nvidia_as_response_format(settings):
    seen = {}

    def handler(req):
        seen.update(json.loads(req.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 10, "completion_tokens": 5}})
    backend = nim_backend(handler)
    gw = gateway_for(settings, backend, build_router(MODEL))
    gw.generate(Caller(user_id=uuid.uuid4(), org_id=uuid.uuid4(), permissions=frozenset({"nhai:analyze"})), Lane.SECURITY_ANALYSIS,
                model=MODEL, messages=[ChatMessage("user", "x")], max_tokens=64, json_schema=output_schema())
    assert seen["response_format"]["json_schema"]["schema"] == output_schema() and seen["model"] == MODEL


def test_the_router_sends_each_capability_to_its_approved_model_and_refuses_unapproved_ones():
    r = build_router("nvidia/a", "nvidia/a,nvidia/b", "chat_answer=nvidia/b")
    assert r.for_task("chat_answer") == "nvidia/b" and r.for_task("alert_explanation") == "nvidia/a"
    with pytest.raises(ModelPolicyError):
        build_router("nvidia/a", "nvidia/a", "chat_answer=nvidia/c")        # not approved
    with pytest.raises(ModelPolicyError):
        build_router("nvidia/a", "nvidia/a", "made_up=nvidia/a")            # not a capability


def test_an_unapproved_model_is_refused_never_replaced():
    backend = nim_backend(lambda req: httpx.Response(200, json={}))
    from app.connectors.inference_errors import ProviderFailure
    with pytest.raises(ProviderFailure):
        backend.generate(model="nvidia/other", messages=[ChatMessage("user", "x")], max_tokens=8, temperature=0, timeout_seconds=5)


def test_diagnostics_run_the_structured_check_through_the_real_path(settings):
    s = settings.model_copy(update={"nhai_backend": "test_adapter"})
    out = {}
    router = build_router(TestInferenceAdapter.MODEL)
    assert diagnose.check_inference(s, TestInferenceAdapter(), router, out) is True
    assert out["structured"]["valid"] is True and out["structured"]["citations"] >= 1 and out["provider"]["provider"] == "nvidia_nim"


def test_diagnostics_report_an_unavailable_provider(settings):
    s = settings.model_copy(update={"nhai_backend": "nim"})
    out = {}
    backend = nim_backend(lambda req: httpx.Response(503))
    router = build_router(MODEL)
    assert diagnose.check_inference(s, backend, router, out) is False
    assert out["structured"]["valid"] is False and out["structured"]["rejected"] == "backend_unavailable"


def test_the_database_check_flags_a_worker_that_does_not_use_its_dedicated_role(settings):
    """Run with the API's role on purpose: the diagnosis must refuse it (wrong role, whole-table reads)."""
    out = {}
    assert diagnose.check_db(settings, out) is False
    assert out["db"]["role"] == "novrsoc_app" and out["db"]["superuser"] is False and out["db"]["bypass_rls"] is False
    assert any("novrsoc_nhai" in p for p in out["db"]["problems"])
    assert any(p.startswith("alerts_whole_table") for p in out["db"]["problems"])


def test_the_synthetic_bundle_is_labelled_and_never_names_a_real_organization():
    b = diagnose.synthetic_bundle()
    assert "DIAGNOSTIC SYNTHETIC" in b.evidence[0].excerpt and "not a real event" in b.evidence[0].excerpt
