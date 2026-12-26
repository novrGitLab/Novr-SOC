"""Vulnerability Lifecycle Management: Discover, Assess, Validate, Prioritize, Remediate, Verify, Close.

A layer over the VMS (app/modules/vms): the VMS keeps the scopes, scan jobs, findings, remediation tasks and the worker protocol;
this module adds the guided scan profiles and runs, discovery registration, the credential bindings, per-source evidence, the explained
risk, the remediation approvals and the engine matrix. Each concern lives in its own file and registers on the shared router; permissions
are the VMS ones (vms:read, vms:scan, vms:scope, vms:manage) and every route is tenant-scoped by row-level security.
"""
from __future__ import annotations

from app.modules import ModuleInfo
from app.modules.vlm.common import router  # noqa: F401  (the loader reads `router`)
from app.modules.vlm import findings_api, remediation_api, risk_runs_api, scans, vault_api, views_api  # noqa: F401,E402  (importing registers the routes)

MODULE = ModuleInfo(name="vlm", workstream="B", prefix="/api/v1/vlm",
                    summary="Vulnerability lifecycle: scan profiles and runs, discovery, credentials, evidence, risk, remediation, engines")
