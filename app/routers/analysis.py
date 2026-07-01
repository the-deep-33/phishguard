"""
Email Analysis Router
---------------------
POST /api/v1/analyze — glavna ruta
"""

import base64
import logging

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel

from app.models.email_models import EmailAnalysisRequest, EmailAnalysisResponse
from app.services.orchestrator import analyze_email
from app.services.attachment_analysis import analyze_single_attachment

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1", tags=["analysis"])


@router.post("/analyze", response_model=EmailAnalysisResponse)
async def analyze_email_endpoint(request: EmailAnalysisRequest):
    """Endpoint za analizu emaila."""
    logger.info(f"📧 Primljen request: raw_eml={bool(request.raw_eml)}, subject={request.subject}")
    
    try:
        result = await analyze_email(request)
        return result
    except Exception as e:
        logger.exception("Greška u analizi emaila")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Interna greška: {str(e)}"
        )


@router.get("/health")
async def health_check():
    return {"status": "ok", "service": "PhishGuard API"}


class AttachmentRequest(BaseModel):
    filename: str
    content_type: str
    data_base64: str
    size_bytes: int


@router.post("/analyze-attachment")
async def analyze_attachment_endpoint(req: AttachmentRequest):
    """Analizira attachment fajl."""
    data = base64.b64decode(req.data_base64)
    attachment = {
        "filename": req.filename,
        "content_type": req.content_type,
        "data": data,
        "size_bytes": req.size_bytes,
    }
    result = await analyze_single_attachment(attachment)
    return {
        "filename": result.filename,
        "has_macros": result.has_macros,
        "vt_malicious": result.vt_malicious,
        "sha256": result.sha256,
        "score": result.score,
        "macro_indicators": result.macro_indicators,
    }