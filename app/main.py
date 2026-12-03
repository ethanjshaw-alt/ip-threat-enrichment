"""FastAPI application entry point.

Run with:  uvicorn app.main:app --reload
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.config import get_settings
from app.database import init_db
from app.errors import register_error_handlers
from app.middleware import BodySizeLimitMiddleware
from app.routers import dashboard, health, imports, ips, stats

logger = logging.getLogger("app")


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=level.upper(),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    init_db()
    if settings.demo_mode:
        logger.warning(
            "DEMO MODE: no ABUSEIPDB_API_KEY set - using offline sample responses (app/fixtures)."
        )
    else:
        logger.info("LIVE MODE: enrichment calls go to %s", settings.abuseipdb_base_url)
    yield


settings = get_settings()
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Enrich suspicious IP addresses with AbuseIPDB threat intelligence, score their risk, "
        "and manage an analyst watchlist."
    ),
    lifespan=lifespan,
)
register_error_handlers(app)
# Allow the configured upload size plus headroom for multipart framing.
app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=settings.max_upload_bytes + 64 * 1024)

app.include_router(ips.router)
app.include_router(imports.router)
app.include_router(stats.router)
app.include_router(health.router)
app.include_router(dashboard.router)
app.mount("/static", StaticFiles(directory=Path(__file__).resolve().parent / "static"), name="static")
