"""Vulnerability Lifecycle Management: Discover, Assess, Validate, Prioritize, Remediate, Verify, Close.

A layer over the VMS (app/modules/vms): the VMS keeps the scopes, scan jobs, findings, remediation tasks and the worker protocol;
this module adds the guided scan profiles and runs, discovery registration, the credential bindings, per-source evidence, the explained
risk, the remediation approvals and the engine matrix. Each concern is a sub-router mounted below; permissions are the VMS ones
(vms:read, vms:scan, vms:scope, vms:manage) and every route is tenant-scoped by row-level security.
"""
from __future__ import annotations

from fastapi import APIRouter

from app.modules import ModuleInfo
from app.modules.vlm import findings_api, remediation_api, scans, vault_api, views_api

MODULE = ModuleInfo(name="vlm", workstream="B", prefix="/api/v1/vlm",
                    summary="Vulnerability lifecycle: scan profiles and runs, discovery, credentials, evidence, risk, remediation, engines")
router = APIRouter(prefix="/api/v1/vlm", tags=["vlm"])
router.include_router(scans.router)
router.include_router(vault_api.router)
router.include_router(findings_api.router)
router.include_router(remediation_api.router)
router.include_router(views_api.router)
