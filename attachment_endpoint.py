"""
Attachment Analysis Endpoint
Dodaj ovo u app/routers/analysis.py
"""

from fastapi import APIRouter
from pydantic import BaseModel
import base64

from app.services.attachment_analysis import analyze_single_attachment
from app.models.email_models import AttachmentAnalysisResult

router = APIRouter(prefix="/api/v1", tags=["analysis"])


class AttachmentRequest(BaseModel):
    filename: str
    content_type: str
    data_base64: str
    size_bytes: int


@router.post("/analyze-attachment", response_model=AttachmentAnalysisResult)
async def analyze_attachment_endpoint(req: AttachmentRequest):
    """
    Analizira jedan attachment fajl.
    Prima base64 encoded data, vraća olevba analizu.
    """
    data = base64.b64decode(req.data_base64)
    
    attachment = {
        "filename": req.filename,
        "content_type": req.content_type,
        "data": data,
        "size_bytes": req.size_bytes,
        "sha256": None,  # biće izračunato u servisu
    }
    
    result = await analyze_single_attachment(attachment)
    return result
