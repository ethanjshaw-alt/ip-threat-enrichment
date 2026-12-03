"""POST /import/log - upload a log file, extract IPs, and add/enrich the public ones."""

from __future__ import annotations

import logging
import os
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, UploadFile
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.errors import AppError
from app.log_parser import extract_ips
from app.models import Source
from app.schemas import LogImportResult, RejectedIP, validate_tags
from app.services.abuseipdb import AbuseIPDBClient, get_abuseipdb_client
from app.services.watchlist import add_many
from app.validation import is_public_ip

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/import", tags=["import"])

READ_CHUNK = 64 * 1024


def _safe_filename(name: str | None) -> str | None:
    """Keep only the base name, printable characters, max 100 chars (it ends up in notes)."""
    if not name:
        return None
    base = os.path.basename(name.replace("\\", "/"))
    cleaned = "".join(ch for ch in base if ch.isprintable())[:100]
    return cleaned or None


async def _read_limited(upload: UploadFile, max_bytes: int) -> bytes:
    """Read the upload in chunks, refusing anything larger than ``max_bytes``."""
    chunks: list[bytes] = []
    size = 0
    while chunk := await upload.read(READ_CHUNK):
        size += len(chunk)
        if size > max_bytes:
            raise AppError(
                413, "payload_too_large", f"Log file is too large; the limit is {max_bytes} bytes."
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post(
    "/log",
    response_model=LogImportResult,
    summary="Upload a log file; every public IP in it is enriched and added",
    responses={
        413: {"description": "File larger than MAX_UPLOAD_BYTES"},
        415: {"description": "File is not text"},
    },
)
async def import_log(
    db: Annotated[Session, Depends(get_db)],
    client: Annotated[AbuseIPDBClient, Depends(get_abuseipdb_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    file: Annotated[UploadFile, File(description="Plain-text log file, e.g. auth.log or access.log")],
    tags: Annotated[str, Form(description="Optional comma-separated tags for every imported IP")] = "",
) -> LogImportResult:
    raw = await _read_limited(file, settings.max_upload_bytes)
    if b"\x00" in raw:
        raise AppError(415, "unsupported_media_type", "Uploaded file looks binary; upload a plain-text log.")
    text = raw.decode("utf-8", errors="replace")
    filename = _safe_filename(file.filename)

    # Same tag rules as the JSON endpoints.
    try:
        tag_list = validate_tags([t for t in (part.strip() for part in tags.split(",")) if t])
    except ValueError as exc:
        raise AppError(422, "validation_error", str(exc)) from None

    extracted = extract_ips(text)
    public: list[str] = []
    non_public: list[str] = []
    for ip in extracted.ips:
        (public if is_public_ip(ip) else non_public).append(ip)

    truncated = len(public) > settings.max_ips_per_import
    to_add = public[: settings.max_ips_per_import]
    logger.info(
        "Log import %r: %d lines, %d unique IPs (%d public), importing %d",
        filename, extracted.lines_scanned, len(extracted.ips), len(public), len(to_add),
    )

    note = f"Imported from {filename}" if filename else "Imported from uploaded log"
    # Non-public IPs are passed through so the response explains why each was skipped
    # (validation rejects them without any API call). Capped so the response stays small.
    result = add_many(
        db, client, settings, to_add + non_public[: settings.max_ips_per_import],
        notes=note, tags=tag_list, source=Source.log_import,
    )
    if truncated:
        result.rejected.extend(
            RejectedIP(input=ip, reason="Skipped: MAX_IPS_PER_IMPORT limit reached.")
            for ip in public[settings.max_ips_per_import :][:100]
        )
    result.summary["submitted"] = len(extracted.ips)

    return LogImportResult(
        **result.model_dump(),
        filename=filename,
        lines_scanned=extracted.lines_scanned,
        unique_ips_found=len(extracted.ips),
        truncated=truncated,
    )
