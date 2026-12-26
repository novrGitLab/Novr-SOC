"""The one router every VLM sub-module registers its routes on (the module loader validates a single flat router)."""
from __future__ import annotations

from fastapi import APIRouter

from app.routers._responses import ERRORS

router = APIRouter(prefix="/api/v1/vlm", tags=["vlm"], responses=ERRORS)
