"""NVIDIA NIM inference backend for NHAAI / NOVR INTELLIGENCE (DEC-1: NVIDIA NIM is the selected hosted provider).

NIM speaks the OpenAI chat-completions protocol. This adapter implements the `InferenceBackend` protocol
(app/connectors/inference.py) and nothing else: it has no knowledge of evidence, redaction, citations or budgets. Those stay
in the worker (egress.py before the request, validate.py after it, usage.py around it).

Configuration (read by the NHAAI worker only; the API process never constructs this class):
  base URL   NP_LLM_BASE_URL, else NIM_BASE_URL, else https://integrate.api.nvidia.com/v1
  model      NP_BULK_MODEL, else nvidia/nemotron-3.5-bolt-e4b
  API key    a FILE named by NOVRSOC_NHAI_NIM_API_KEY_FILE (mode 0400, the key and nothing else). The value is read per
             process start, held in memory, sent only in the Authorization header, and never logged, returned or put in an
             error message.

The base URL must be https, must not carry credentials, a query or a fragment, and its host must end in `.nvidia.com` unless
the operator lists it in NOVRSOC_NHAI_NIM_ALLOWED_HOSTS (for a self-hosted NIM). That stops a mistyped or injected URL from
sending evidence to an arbitrary host. Redirects are never followed.

Every failure is raised as a ProviderFailure with one of the fixed codes (inference_errors.py). Provider text, request bodies
and headers are never copied into an exception.
"""
from __future__ import annotations

import os
import re
import stat
import time as _time
from dataclasses import dataclass
from typing import Mapping, Sequence
from urllib.parse import urlsplit

import httpx

from app.connectors.base import ConnectorHealth, ConnectorUnconfigured
from app.connectors.inference import ChatMessage, Generation
from app.connectors.inference_errors import (AUTH_FAILED, BAD_RESPONSE, OTHER, REFUSED, TIMEOUT, UNAVAILABLE, ProviderFailure,
                                             classify_http_status)

DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"
DEFAULT_BULK_MODEL = "nvidia/nemotron-3.5-bolt-e4b"       # supplied by the Cybernovr developer; not verified against the catalogue
DEFAULT_HOST_SUFFIXES = (".nvidia.com",)
MODEL_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$")
PLACEHOLDER_KEYS = {"", "your-key-here", "REPLACE_WHEN_OBTAINED"}
THINK_BLOCK = re.compile(r"<think>[\s\S]*?</think>")
THINK_TAIL = re.compile(r"^[\s\S]*?</think>")
CHARS_PER_TOKEN = 3.0


@dataclass(frozen=True)
class NimConfig:
    base_url: str
    model: str
    key_file: str
    timeout_seconds: float


def resolve_base_url(env: Mapping[str, str], extra_hosts: Sequence[str] = ()) -> str:
    """NP_LLM_BASE_URL, then NIM_BASE_URL, then the NVIDIA default. Validated; ConnectorUnconfigured otherwise."""
    raw = (env.get("NP_LLM_BASE_URL") or env.get("NIM_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")
    parts = urlsplit(raw)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host:
        raise ConnectorUnconfigured("The NIM base URL must be an https URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConnectorUnconfigured("The NIM base URL must not contain credentials, a query or a fragment")
    allowed = {h.strip().lower() for h in extra_hosts if h.strip()}
    if host not in allowed and not any(host.endswith(sfx) for sfx in DEFAULT_HOST_SUFFIXES):
        raise ConnectorUnconfigured("The NIM base URL host is not allowed: it must end in .nvidia.com or be listed in "
                                    "NOVRSOC_NHAI_NIM_ALLOWED_HOSTS")
    return raw


def resolve_model(env: Mapping[str, str]) -> str:
    model = (env.get("NP_BULK_MODEL") or DEFAULT_BULK_MODEL).strip()
    if not MODEL_PATTERN.match(model):
        raise ConnectorUnconfigured("NP_BULK_MODEL is not a valid model identifier")
    return model


def read_key_file(path: str) -> str:
    """The API key from a file. Errors name the setting, never the value. On POSIX a group- or world-readable file is refused."""
    if not path:
        raise ConnectorUnconfigured("NOVRSOC_NHAI_NIM_API_KEY_FILE is not set")
    try:
        st = os.stat(path)
        if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ConnectorUnconfigured("NOVRSOC_NHAI_NIM_API_KEY_FILE must not be readable by group or others (use mode 0400)")
        with open(path, "r", encoding="utf-8") as fh:
            key = fh.read().strip()
    except ConnectorUnconfigured:
        raise
    except OSError:
        raise ConnectorUnconfigured("NOVRSOC_NHAI_NIM_API_KEY_FILE cannot be read") from None
    if key in PLACEHOLDER_KEYS or key.startswith("[") or any(c.isspace() for c in key):
        raise ConnectorUnconfigured("NOVRSOC_NHAI_NIM_API_KEY_FILE does not contain an API key")
    return key


def config_from(env: Mapping[str, str], settings) -> NimConfig:
    hosts = [h for h in (getattr(settings, "nhai_nim_allowed_hosts", "") or "").split(",")]
    return NimConfig(base_url=resolve_base_url(env, hosts), model=resolve_model(env),
                     key_file=getattr(settings, "nhai_nim_api_key_file", "") or "",
                     timeout_seconds=float(getattr(settings, "nhai_nim_timeout_seconds", 60)))


def completion_text(body: object) -> tuple[str, str | None]:
    """(answer text, finish_reason). Inline <think> blocks are removed. Raises ProviderFailure(REFUSED / BAD_RESPONSE)."""
    choices = body.get("choices") if isinstance(body, dict) else None
    choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
    if choice is None:
        raise ProviderFailure(BAD_RESPONSE)
    msg = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    finish = choice.get("finish_reason") if isinstance(choice.get("finish_reason"), str) else None
    if msg.get("refusal") or finish == "content_filter":
        raise ProviderFailure(REFUSED)
    raw = msg.get("content") if isinstance(msg.get("content"), str) else ""
    text = THINK_TAIL.sub("", THINK_BLOCK.sub("", raw), count=1) if "</think>" in raw else raw
    text = text.strip()
    if not text:
        raise ProviderFailure(BAD_RESPONSE)
    return text, finish


class NimBackend:
    """OpenAI-compatible chat completions on NVIDIA NIM. One request per call; retries and fallback live in provider_policy."""

    name = "nim"

    def __init__(self, cfg: NimConfig, api_key: str, *, transport: httpx.BaseTransport | None = None):
        self.cfg = cfg
        self._client = httpx.Client(base_url=cfg.base_url, timeout=cfg.timeout_seconds, transport=transport, follow_redirects=False,
                                    verify=True, headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json",
                                                          "Content-Type": "application/json"})

    @classmethod
    def from_environment(cls, env: Mapping[str, str], settings, *, transport: httpx.BaseTransport | None = None) -> "NimBackend":
        cfg = config_from(env, settings)
        return cls(cfg, read_key_file(cfg.key_file), transport=transport)

    def _post(self, path: str, body: dict, timeout: float) -> dict:
        try:
            r = self._client.post(path, json=body, timeout=timeout)
        except httpx.TimeoutException:
            raise ProviderFailure(TIMEOUT) from None
        except httpx.HTTPError:
            raise ProviderFailure(UNAVAILABLE) from None
        if r.status_code != 200:
            raise ProviderFailure(classify_http_status(r.status_code))
        try:
            data = r.json()
        except ValueError:
            raise ProviderFailure(BAD_RESPONSE) from None
        if not isinstance(data, dict):
            raise ProviderFailure(BAD_RESPONSE)
        return data

    def generate(self, *, model: str, messages: Sequence[ChatMessage], max_tokens: int, temperature: float,
                 timeout_seconds: float, json_schema: Mapping | None = None) -> Generation:
        started = _time.monotonic()
        body: dict = {"model": model, "stream": False, "max_tokens": max_tokens, "temperature": temperature,
                      "messages": [{"role": m.role, "content": m.content} for m in messages]}
        if json_schema is not None:      # schema-constrained decoding; validate.py stays the authority on the answer
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "nhaai_result", "schema": dict(json_schema)}}
        data = self._post("/chat/completions", body, min(timeout_seconds, self.cfg.timeout_seconds))
        text, _finish = completion_text(data)
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        pt, ct = usage.get("prompt_tokens"), usage.get("completion_tokens")
        if not isinstance(pt, int) or not isinstance(ct, int):          # never record a free request: estimate when unreported
            pt = int(-(-sum(len(m.content) for m in messages) // CHARS_PER_TOKEN))
            ct = int(-(-len(text) // CHARS_PER_TOKEN))
        return Generation(model=model, text=text, prompt_tokens=max(0, pt), completion_tokens=max(0, ct),
                          latency_ms=int((_time.monotonic() - started) * 1000))

    def available_models(self) -> list[str]:
        return [self.cfg.model]          # the catalogue endpoint is public and says nothing about the key, so it is not called

    def health(self) -> ConnectorHealth:
        """Proves the key is accepted without sending any content: an empty message list is refused by the gateway after the
        key check (401/403 for a bad key, 400/422 for a good one). Called by the worker, never by the API."""
        try:
            r = self._client.post("/chat/completions", json={"model": self.cfg.model, "messages": [], "max_tokens": 1}, timeout=10)
        except httpx.TimeoutException:
            return ConnectorHealth("NIM", configured=True, reachable=False, tls_verified=True, detail=TIMEOUT)
        except httpx.HTTPError:
            return ConnectorHealth("NIM", configured=True, reachable=False, tls_verified=True, detail=UNAVAILABLE)
        if r.status_code in (400, 422, 200):
            return ConnectorHealth("NIM", configured=True, reachable=True, tls_verified=True, detail="key accepted")
        if r.status_code == 404:
            return ConnectorHealth("NIM", configured=True, reachable=False, tls_verified=True, detail="model not found")
        if r.status_code == 429:
            return ConnectorHealth("NIM", configured=True, reachable=True, tls_verified=True, detail="rate_limited")
        code = classify_http_status(r.status_code)
        return ConnectorHealth("NIM", configured=True, reachable=code != AUTH_FAILED and code != OTHER, tls_verified=True, detail=code)
