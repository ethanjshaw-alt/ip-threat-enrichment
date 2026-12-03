"""GET /dashboard - a small single-page UI on top of the API (Jinja2 template + fetch)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.config import Settings, get_settings

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=Path(__file__).resolve().parent.parent / "templates")

# Strict Content-Security-Policy: only this server's own scripts/styles may run, and the
# page can only talk to this API. Combined with textContent rendering this blocks XSS.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


@router.get("/", response_class=RedirectResponse)
def root() -> RedirectResponse:
    return RedirectResponse(url="/dashboard")


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, settings: Annotated[Settings, Depends(get_settings)]) -> HTMLResponse:
    response = templates.TemplateResponse(
        request,
        "dashboard.html",
        {"app_name": settings.app_name, "mode": "demo" if settings.demo_mode else "live"},
    )
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
