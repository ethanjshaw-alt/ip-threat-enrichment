"""Consistent JSON error responses.

Every error returned by the API has the same shape::

    {"error": {"code": "not_found", "message": "Watchlist entry 7 not found", "details": null}}

Unexpected exceptions are logged server-side (with traceback) but the client
only ever sees a generic message, so no stack traces or internals leak.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger(__name__)


class AppError(Exception):
    """An expected, client-facing error with an HTTP status and a stable error code."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details
        self.headers = headers


class NotFoundError(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(404, "not_found", message)


class ConflictError(AppError):
    def __init__(self, message: str, details: Any = None) -> None:
        super().__init__(409, "conflict", message, details)


class RateLimitedError(AppError):
    """AbuseIPDB answered HTTP 429 (or we are still inside the back-off window)."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(
            429,
            "rate_limited",
            "AbuseIPDB rate limit reached. Try again later.",
            details={"retry_after_seconds": retry_after_seconds},
            headers={"Retry-After": str(retry_after_seconds)},
        )


class UpstreamError(AppError):
    """AbuseIPDB could not be reached or returned an unexpected response."""

    def __init__(self, message: str = "Threat-intelligence provider is unavailable.") -> None:
        super().__init__(502, "upstream_error", message)


# Map common HTTP status codes to stable error codes.
_STATUS_CODES: dict[int, str] = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    429: "rate_limited",
}


def error_body(code: str, message: str, details: Any = None) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "details": details}}


def _clean_validation_errors(exc: RequestValidationError) -> list[dict[str, Any]]:
    """Reduce Pydantic's error list to field/message pairs (drop internal 'ctx', 'url', etc.)."""
    cleaned = []
    for err in exc.errors():
        loc = [str(part) for part in err.get("loc", ()) if part not in ("body", "query", "path")]
        msg = str(err.get("msg", "Invalid value"))
        # Pydantic prefixes messages from custom validators with "Value error, ".
        msg = msg.removeprefix("Value error, ")
        cleaned.append({"field": ".".join(loc) or None, "message": msg})
    return cleaned


def register_error_handlers(app: FastAPI) -> None:
    """Attach the JSON error handlers to the FastAPI app."""

    @app.exception_handler(AppError)
    async def _app_error(_: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=jsonable_encoder(error_body(exc.code, exc.message, exc.details)),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = _clean_validation_errors(exc)
        message = details[0]["message"] if len(details) == 1 else "Request validation failed."
        return JSONResponse(status_code=422, content=error_body("validation_error", message, details))

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _STATUS_CODES.get(exc.status_code, "http_error")
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(code, str(exc.detail)),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        # Full traceback goes to the server log only - never to the client.
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500,
            content=error_body("internal_error", "An unexpected error occurred."),
        )
