"""Upload route - POST /api/v1/sessions."""

import logging
import os

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool

from api.storage import save_session
from core.analysis.engine import AnalysisEngine
from core.normalizer import normalize
from parsers import auto_detect_vendor, get_parser

logger = logging.getLogger(__name__)

router = APIRouter()
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_MB", "50")) * 1024 * 1024
engine = AnalysisEngine()


@router.post("/sessions")
async def upload_session(
    file: UploadFile = File(...),
    vendor: str | None = Form(None),
):
    """Upload a firewall config file for analysis."""
    raw_content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_content) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB upload limit "
            "(set MAX_UPLOAD_MB to change it).",
        )
    filename = file.filename or "unknown"
    # Parsing and analysis are CPU-bound; run them off the event loop so one
    # large upload doesn't stall every other request.
    return await run_in_threadpool(_process_upload, raw_content, filename, vendor)


def _process_upload(raw_content: bytes, filename: str, vendor: str | None) -> dict:
    if not raw_content.strip():
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    if not vendor:
        vendor = auto_detect_vendor(raw_content)
        if not vendor:
            raise HTTPException(
                status_code=400,
                detail="Could not auto-detect vendor. Please specify the vendor parameter.",
            )

    try:
        parser = get_parser(vendor)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    try:
        ast = parser.parse(raw_content)
    except Exception as e:
        logger.info("Parse failed for %s: %s", filename, e)
        raise HTTPException(status_code=400, detail=f"Failed to parse config: {e}") from e

    try:
        session_data = parser.normalize(ast)
    except Exception as e:
        logger.exception("Normalize failed for %s", filename)
        raise HTTPException(status_code=500, detail=f"Failed to normalize config: {e}") from e

    try:
        session_obj = normalize(
            vendor, session_data, source_filename=filename, source_content=raw_content
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    result = engine.analyze(session_obj)

    session_dict = session_obj.model_dump(mode="json")
    session_dict["health_score"] = result.health_score
    session_dict["finding_counts"] = result.finding_counts

    findings = [f.model_dump(mode="json") for f in result.findings]

    session_id = save_session(session_dict, findings, raw_content, filename)

    return {
        "id": session_id,
        "vendor": vendor,
        "hostname": session_obj.hostname,
        "rule_count": session_obj.rule_count,
        "health_score": result.health_score,
        "finding_counts": result.finding_counts,
    }
