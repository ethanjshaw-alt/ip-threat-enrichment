"""GET /health - liveness check that also reports demo/live mode."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from app.config import Settings, get_settings

router = APIRouter(tags=["health"])


@router.get("/health", summary="App status and demo/live mode")
def health(settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, object]:
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "mode": "demo" if settings.demo_mode else "live",
        "cache_ttl_hours": settings.cache_ttl_hours,
    }
