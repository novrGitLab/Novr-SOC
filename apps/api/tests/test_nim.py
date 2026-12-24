"""NVIDIA NIM adapter (DEC-1), its policy wrapper and the worker's egress routing.

No network: httpx.MockTransport answers every request. All content is synthetic. The API key in these tests is a random
string written to a temporary file; no real key is ever read.
"""
import json
import os
import secrets
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest

from app.connectors.base import ConnectorUnconfigured
from app.connectors.inference import ChatMessage
from app.connectors.inference_errors import (AUTH_FAILED, BAD_RESPONSE, RATE_LIMITED, REFUSED, TIMEOUT, UNAVAILABLE, ProviderFailure)
from app.connectors.nim import (DEFAULT_BASE_URL, DEFAULT_BULK_MODEL, NimBackend, NimConfig, completion_text, read_key_file,
                                resolve_base_url, resolve_model)
from app.connectors.provider_policy import REGISTRY, PolicyBackend, RetryPolicy, require_usable
from app.nhai import worker
from novrsoc_contracts.v1.common import ResourceRef
from novrsoc_contracts.v1.nhai import ContextBundle, EvidenceItem, NhaiTask

KEY = "nvapi-" + secrets.token_hex(16)
MSGS = [ChatMessage("system", "rules"), ChatMessage("user", "{\"evidence\": []}")]
SCHEMA = {"type": "object", "properties": {"summary": {"type": "string"}}}


def reply(content="{\"summary\": \"ok\"}", **extra):
    msg = {"role": "assistant", "content": content}
    msg.update(extra.pop("message", {}))
    body = {"choices": [{"index": 0, "message": msg, "finish_reason": extra.pop("finish_reason", "stop")}],
            "usage": {"prompt_tokens": 120, "completion_tokens": 30}}
    body.update(extra)
    return body


def backend(handler, timeout=60.0) -> NimBackend:
    return NimBackend(NimConfig(DEFAULT_BASE_URL, DEFAULT_BULK_MODEL, "", timeout), KEY, transport=httpx.MockTransport(handler))


def call(b, **kw):
    args = dict(model=DEFAULT_BULK_MODEL, messages=MSGS, max_tokens=256, temperature=0.1, timeout_seconds=30, json_schema=SCHEMA)
    args.update(kw)
    return b.generate(**args)


# ---- configuration -------------------------------------------------------------------------------------------------
def test_base_url_precedence_and_default():
    assert resolve_base_url({}) == DEFAULT_BASE_URL
    assert resolve_base_url({"NIM_BASE_URL": "https://b.nvidia.com/v1/"}) == "https://b.nvidia.com/v1"
    assert resolve_base_url({"NP_LLM_BASE_URL": "https://a.nvidia.com/v1", "NIM_BASE_URL": "https://b.nvidia.com/v1"}) == "https://a.nvidia.com/v1"


@pytest.mark.parametrize("url", ["http://integrate.api.nvidia.com/v1", "https://evil.example/v1", "https://u:p" + "@" + "integrate.api.nvidia.com/v1",
                                 "https://integrate.api.nvidia.com/v1?x=1", "https://nvidia.com.evil.example/v1", "ftp://x.nvidia.com", "not a url"])
def test_unsafe_base_urls_are_refused(url):
    with pytest.raises(ConnectorUnconfigured):
        resolve_base_url({"NP_LLM_BASE_URL": url})


def test_a_self_hosted_host_must_be_listed():
    with pytest.raises(ConnectorUnconfigured):
        resolve_base_url({"NIM_BASE_URL": "https://nim.internal.example/v1"})
    assert resolve_base_url({"NIM_BASE_URL": "https://nim.internal.example/v1"}, ["nim.internal.example"]).startswith("https://nim.internal")


def test_model_default_override_and_validation():
    assert resolve_model({}) == DEFAULT_BULK_MODEL == "nvidia/nemotron-3.5-bolt-e4b"
    assert resolve_model({"NP_BULK_MODEL": "meta/llama-3.1-8b-instruct"}) == "meta/llama-3.1-8b-instruct"
    with pytest.raises(ConnectorUnconfigured):
        resolve_model({"NP_BULK_MODEL": "bad model; rm -rf"})


def test_key_file_is_read_and_never_echoed(tmp_path):
    f = tmp_path / "nim.key"
    f.write_text(KEY + "\n")
    if os.name == "posix":
        f.chmod(0o400)
    assert read_key_file(str(f)) == KEY
    for bad in ("", "REPLACE_WHEN_OBTAINED", "your-key-here", "[placeholder]", "two words"):
        if os.name == "posix":
            f.chmod(0o600)                       # a 0400 file cannot be rewritten; the read below is still done at 0400
        f.write_text(bad)
        if os.name == "posix":
            f.chmod(0o400)
        with pytest.raises(ConnectorUnconfigured) as e:
            read_key_file(str(f))
        assert KEY not in str(e.value)
    with pytest.raises(ConnectorUnconfigured) as e:
        read_key_file(str(tmp_path / "missing.key"))
    assert str(tmp_path) not in str(e.value)


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_a_group_readable_key_file_is_refused(tmp_path):
    f = tmp_path / "nim.key"
    f.write_text(KEY)
    f.chmod(0o640)
    with pytest.raises(ConnectorUnconfigured):
        read_key_file(str(f))


# ---- the request and the response ----------------------------------------------------------------------------------
def test_request_shape_auth_header_and_structured_output():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"], seen["auth"], seen["body"] = str(request.url), request.headers.get("authorization"), json.loads(request.content)
        return httpx.Response(200, json=reply())
    gen = call(backend(handler))
    assert seen["url"] == DEFAULT_BASE_URL + "/chat/completions" and seen["auth"] == f"Bearer {KEY}"
    body = seen["body"]
    assert body["model"] == DEFAULT_BULK_MODEL and body["stream"] is False and body["max_tokens"] == 256
    assert body["response_format"]["type"] == "json_schema" and body["response_format"]["json_schema"]["schema"] == SCHEMA
    assert [m["role"] for m in body["messages"]] == ["system", "user"]
    assert gen.text == "{\"summary\": \"ok\"}" and (gen.prompt_tokens, gen.completion_tokens) == (120, 30)


def test_unreported_usage_is_estimated_never_zero():
    def handler(_):
        body = reply()
        del body["usage"]
        return httpx.Response(200, json=body)
    gen = call(backend(handler))
    assert gen.prompt_tokens > 0 and gen.completion_tokens > 0


def test_reasoning_blocks_are_removed():
    assert completion_text(reply("<think>step 1\nstep 2</think>{\"summary\": \"x\"}"))[0] == "{\"summary\": \"x\"}"
    assert completion_text(reply("reasoning without an opening tag</think>{\"a\": 1}"))[0] == "{\"a\": 1}"


@pytest.mark.parametrize("status,code", [(401, AUTH_FAILED), (403, AUTH_FAILED), (429, RATE_LIMITED), (500, UNAVAILABLE), (503, UNAVAILABLE),
                                         (504, TIMEOUT), (422, BAD_RESPONSE)])
def test_http_failures_become_fixed_codes_without_provider_text(status, code):
    secret_text = "internal-host-7 said: " + KEY

    def handler(_):
        return httpx.Response(status, text=secret_text)
    with pytest.raises(ProviderFailure) as e:
        call(backend(handler))
    assert e.value.code == code and secret_text not in str(e.value) and KEY not in repr(e.value) and KEY not in e.value.user_message


def test_timeout_and_connection_errors():
    def slow(_):
        raise httpx.ReadTimeout("x")

    def down(_):
        raise httpx.ConnectError("y")
    with pytest.raises(ProviderFailure) as e:
        call(backend(slow))
    assert e.value.code == TIMEOUT
    with pytest.raises(ProviderFailure) as e:
        call(backend(down))
    assert e.value.code == UNAVAILABLE


def test_refusals_and_malformed_answers():
    for body, code in ((reply(message={"refusal": "I cannot help"}), REFUSED), (reply(finish_reason="content_filter"), REFUSED),
                       (reply(content=""), BAD_RESPONSE), ({"choices": []}, BAD_RESPONSE), ({"nothing": 1}, BAD_RESPONSE)):
        with pytest.raises(ProviderFailure) as e:
            call(backend(lambda _, b=body: httpx.Response(200, json=b)))
        assert e.value.code == code
    with pytest.raises(ProviderFailure) as e:
        call(backend(lambda _: httpx.Response(200, text="<html>not json</html>")))
    assert e.value.code == BAD_RESPONSE


def test_redirects_are_not_followed():
    def handler(request):
        return httpx.Response(302, headers={"location": "https://evil.example/steal"})
    with pytest.raises(ProviderFailure) as e:
        call(backend(handler))
    assert e.value.code != "success"


def test_health_sends_no_content_and_reads_the_status():
    sent = []

    def ok(request):
        sent.append(json.loads(request.content))
        return httpx.Response(400, json={"error": "empty messages"})
    h = backend(ok).health()
    assert h.reachable is True and sent[0]["messages"] == []
    assert backend(lambda _: httpx.Response(401)).health().reachable is False
    assert backend(lambda _: httpx.Response(404)).health().reachable is False
    assert backend(lambda _: httpx.Response(429)).health().reachable is True


# ---- registry and policy wrapper -----------------------------------------------------------------------------------
def test_nim_is_registered_as_the_selected_external_provider():
    info = require_usable("nim", "production")
    assert info.kind == "external" and info.approved and info.implemented


def policy(handler, attempts=2):
    return PolicyBackend(backend(handler), REGISTRY["nim"], [DEFAULT_BULK_MODEL], retry=RetryPolicy(max_attempts=attempts), sleep=lambda _s: None)


def run(pb, model=DEFAULT_BULK_MODEL):
    return pb.generate(model=model, messages=MSGS, max_tokens=64, temperature=0.1, timeout_seconds=120, json_schema=SCHEMA)


def test_nim_answers_and_is_recorded_as_the_provider():
    pb = policy(lambda _: httpx.Response(200, json=reply()))
    gen = run(pb)
    assert gen.model == DEFAULT_BULK_MODEL and pb.last_provider == "nim" and pb.last_model == DEFAULT_BULK_MODEL


def test_provider_trouble_fails_clearly_with_no_fallback_and_is_retried_a_bounded_number_of_times():
    hits = []

    def handler(_):
        hits.append(1)
        return httpx.Response(503)
    with pytest.raises(ProviderFailure) as e:
        run(policy(handler))
    assert e.value.code == UNAVAILABLE and len(hits) == 2


def test_auth_failure_refusal_and_bad_response_are_raised_not_rerouted():
    with pytest.raises(ProviderFailure) as e:
        run(policy(lambda _: httpx.Response(401)))
    assert e.value.code == AUTH_FAILED
    for body in (reply(message={"refusal": "no"}), reply(content="")):
        with pytest.raises(ProviderFailure) as e:
            run(policy(lambda _, b=body: httpx.Response(200, json=b)))
        assert e.value.code in (REFUSED, BAD_RESPONSE)


def test_a_model_that_is_not_approved_is_refused_and_nothing_is_sent():
    hits = []
    pb = policy(lambda r: hits.append(1) or httpx.Response(200, json=reply()))
    with pytest.raises(ProviderFailure) as e:
        run(pb, model="nvidia/not-approved")
    assert e.value.code == REFUSED and hits == []


# ---- worker routing: the outbound gate -------------------------------------------------------------------------------
def bundle():
    items = [EvidenceItem(citation_id="E1", ref=ResourceRef(type="alert", id="a1"), excerpt="sshd: Invalid user admin from 203.0.113.50 mail bob@mail.example"),
             EvidenceItem(citation_id="E2", ref=ResourceRef(type="user", id="u1"), excerpt="a user record"),
             EvidenceItem(citation_id="E3", ref=ResourceRef(type="vms_finding", id="f1"), excerpt="CVE-2024-0001 on host web-01"),
             EvidenceItem(citation_id="E4", ref=ResourceRef(type="case_timeline", id="c1"), excerpt="analyst free text")]
    return ContextBundle(bundle_id=uuid.uuid4(), org_id=uuid.uuid4(), task=NhaiTask.ALERT_EXPLANATION, subject=ResourceRef(type="alert", id="a"),
                         evidence=items, assembled_at=datetime.now(timezone.utc), assembled_for=uuid.uuid4())


def cfg(enabled=True, types=""):
    return SimpleNamespace(nhai_external_provider_enabled=enabled, nhai_external_allowed_ref_types=types)


OPEN = {"ai_enabled": True, "blocked_ref_types": []}


def test_the_platform_switch_off_sends_nothing_and_there_is_no_local_path():
    pb = policy(lambda _: httpx.Response(200, json=reply()))
    assert worker._route_bundle(pb, bundle(), cfg(False), OPEN) == (None, "external_disabled")


def test_default_approved_types_are_sent_filtered_and_masked_and_credentials_never_are():
    pb = policy(lambda _: httpx.Response(200, json=reply()))
    sendable, err = worker._route_bundle(pb, bundle(), cfg(True, ""), OPEN)
    assert err is None
    assert [e.citation_id for e in sendable.evidence] == ["E1", "E3"]      # `user` is never external; case timelines are not approved by default
    assert "bob@mail.example" not in sendable.evidence[0].excerpt and "[EMAIL]" in sendable.evidence[0].excerpt


def test_an_organization_can_turn_ai_off_or_block_types_but_cannot_widen():
    pb = policy(lambda _: httpx.Response(200, json=reply()))
    assert worker._route_bundle(pb, bundle(), cfg(True), {"ai_enabled": False, "blocked_ref_types": []}) == (None, "ai_disabled_for_org")
    sendable, err = worker._route_bundle(pb, bundle(), cfg(True), {"ai_enabled": True, "blocked_ref_types": ["vms_finding"]})
    assert err is None and [e.citation_id for e in sendable.evidence] == ["E1"]
    sendable, err = worker._route_bundle(pb, bundle(), cfg(True, "alert"), {"ai_enabled": True, "blocked_ref_types": []})
    assert [e.citation_id for e in sendable.evidence] == ["E1"]            # the operator list narrows; org controls never add types


def test_the_development_adapter_is_not_routed_externally():
    from app.connectors.inference import TestInferenceAdapter
    b = bundle()
    assert worker._route_bundle(TestInferenceAdapter(), b, cfg(False), OPEN) == (b, None)
