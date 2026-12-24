"""Per-capability NVIDIA model routing for NHAAI.

Every AI capability (an NhaiTask: alert explanation, finding explanation, asset summary, chat answer, posture analysis, ...) runs on
an explicitly approved NVIDIA model:

  * NOVRSOC_NHAI_APPROVED_MODELS      comma list of the NVIDIA model ids the platform may use (default: the default model only);
  * NOVRSOC_NHAI_CAPABILITY_MODELS    comma list of `task=model` pairs; each model must be in the approved list;
  * the default model is NP_BULK_MODEL (see app/connectors/nim.py) and serves every capability not listed.

A model that is not approved is refused at start-up (the worker does not run) and, per request, by the gateway allow-list. A request
is never silently moved to another model: the model that answered is recorded in the usage ledger and on the draft.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from novrsoc_contracts.v1.nhai import NhaiTask

from app.connectors.nim import MODEL_PATTERN


class ModelPolicyError(ValueError):
    """The model configuration is not valid; the message names the setting, never a secret."""


def _split(raw: str) -> list[str]:
    return [p.strip() for p in (raw or "").split(",") if p.strip()]


@dataclass(frozen=True)
class ModelRouter:
    default: str
    approved: tuple[str, ...]
    by_capability: dict[str, str]

    def for_task(self, task: str) -> str:
        return self.by_capability.get(str(getattr(task, "value", task)), self.default)

    def describe(self) -> dict:
        """No secrets: what runs where, for the admin status."""
        return {"default": self.default, "approved": list(self.approved),
                "capabilities": {t.value: self.for_task(t.value) for t in NhaiTask}}


def build_router(default_model: str, approved_raw: str = "", capability_raw: str = "") -> ModelRouter:
    approved = _split(approved_raw) or [default_model]
    if default_model not in approved:
        approved.insert(0, default_model)
    for m in approved:
        if not MODEL_PATTERN.match(m):
            raise ModelPolicyError("NOVRSOC_NHAI_APPROVED_MODELS contains an invalid model identifier")
    mapping: dict[str, str] = {}
    valid_tasks = {t.value for t in NhaiTask}
    for pair in _split(capability_raw):
        m = re.fullmatch(r"([a-z_]+)=(.+)", pair)
        if not m or m.group(1) not in valid_tasks:
            raise ModelPolicyError(f"NOVRSOC_NHAI_CAPABILITY_MODELS: '{pair.split('=')[0][:40]}' is not a known capability")
        if m.group(2) not in approved:
            raise ModelPolicyError(f"NOVRSOC_NHAI_CAPABILITY_MODELS: the model for {m.group(1)} is not in NOVRSOC_NHAI_APPROVED_MODELS")
        mapping[m.group(1)] = m.group(2)
    return ModelRouter(default=default_model, approved=tuple(dict.fromkeys(approved)), by_capability=mapping)
