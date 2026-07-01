from pydantic import BaseModel, Field
from typing import Optional
from enum import Enum


class RiskLevel(str, Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    DANGEROUS = "dangerous"


# ─── INPUT ───────────────────────────────────────────────────────────────────

class EmailAttachment(BaseModel):
    filename: str
    content_type: Optional[str] = None
    data_base64: Optional[str] = None  # Optional — extension možda nema pristup
    size_bytes: Optional[int] = None
    size_display: Optional[str] = None  # "2.3 MB" — iz Gmail DOM-a


class EmailAnalysisRequest(BaseModel):
    """
    Šalje Chrome extension. Može biti:
    - raw .eml string (full email source)
    - ili već parsovani delovi (iz Gmail JS API-ja)
    """
    raw_eml: Optional[str] = Field(None, description="Ceo .eml source ako je dostupan")

    # Ako extension direktno čita Gmail DOM / API:
    subject: Optional[str] = None
    sender: Optional[str] = None         # "Display Name <email@domain.com>"
    reply_to: Optional[str] = None
    recipients: Optional[list[str]] = None
    body_plain: Optional[str] = None
    body_html: Optional[str] = None
    headers_raw: Optional[dict[str, str]] = None
    attachments: Optional[list[EmailAttachment]] = []


# ─── SIGNAL RESULTS ──────────────────────────────────────────────────────────

class HeaderAnalysisResult(BaseModel):
    spf_pass: Optional[bool] = None
    dkim_pass: Optional[bool] = None
    dmarc_pass: Optional[bool] = None
    reply_to_mismatch: bool = False
    sender_domain: Optional[str] = None
    display_name_spoofing: bool = False
    suspicious_headers: list[str] = []
    domain_age_days: Optional[int] = None
    typosquatting_target: Optional[str] = None
    score: int = Field(0, ge=0, le=100)


class TextAnalysisResult(BaseModel):
    detected_language: Optional[str] = None
    urgency_score: float = Field(0.0, ge=0.0, le=1.0)
    matched_keywords: list[str] = []
    similarity_score: float = Field(0.0, ge=0.0, le=1.0)  # vs phishing templates
    raw_similarity: float = Field(0.0, ge=0.0, le=1.0)
    score: int = Field(0, ge=0, le=100)


class UrlAnalysisResult(BaseModel):
    urls_found: list[str] = []
    malicious_urls: list[str] = []
    suspicious_urls: list[str] = []
    vt_detections: dict[str, int] = {}   # url -> broj VT detekcija
    score: int = Field(0, ge=0, le=100)


class AttachmentAnalysisResult(BaseModel):
    filename: str
    content_type: str
    sha256: Optional[str] = None
    vt_malicious: bool = False
    has_macros: bool = False
    macro_indicators: list[str] = []
    macro_code_preview: list[str] = []
    mime_mismatch: bool = False
    score: int = Field(0, ge=0, le=100)


# ─── FINAL OUTPUT ────────────────────────────────────────────────────────────

class EmailAnalysisResponse(BaseModel):
    risk_level: RiskLevel
    risk_score: int = Field(..., ge=0, le=100, description="Ukupan skor 0-100")

    # Signali po komponentama
    header_analysis: Optional[HeaderAnalysisResult] = None
    text_analysis: Optional[TextAnalysisResult] = None
    url_analysis: Optional[UrlAnalysisResult] = None
    attachment_results: list[AttachmentAnalysisResult] = []

    # LLM output
    explanation_sr: str = Field(..., description="Objašnjenje na srpskom")
    advice_sr: str = Field(..., description="Šta korisnik treba da uradi")

    # Meta
    processing_time_ms: Optional[int] = None

    @classmethod
    def score_to_risk(cls, score: int) -> RiskLevel:
        if score < 35:
            return RiskLevel.SAFE
        elif score < 70:
            return RiskLevel.SUSPICIOUS
        else:
            return RiskLevel.DANGEROUS
