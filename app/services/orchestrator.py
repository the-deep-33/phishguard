"""
Analysis Orchestrator
---------------------
Pokreće sve servise paralelno i agregira rezultate.
"""

import asyncio
import time
import logging
from typing import Optional

from app.models.email_models import EmailAnalysisRequest, EmailAnalysisResponse, RiskLevel
from app.utils.email_parser import parse_raw_eml, parse_structured, ParsedEmail
from app.services.header_analysis import analyze_headers
from app.services.text_analysis import analyze_text



logger = logging.getLogger(__name__)


async def analyze_email(request: EmailAnalysisRequest) -> EmailAnalysisResponse:
    """
    Glavni pipeline:
    1. Parse email
    2. Pokreni sve analize paralelno (asyncio.gather)
    3. LLM agregacija
    4. Vrati rezultat
    """
    start_time = time.time()

    # ─── PARSOVANJE ──────────────────────────────────────────────────────────
    if request.raw_eml:
        parsed = parse_raw_eml(request.raw_eml)
    else:
        parsed = parse_structured(
            subject=request.subject or "",
            sender=request.sender or "",
            reply_to=request.reply_to or "",
            body_plain=request.body_plain or "",
            body_html=request.body_html or "",
            headers_raw=request.headers_raw or {},
            attachments=request.attachments or [],
        )
    # ─── SENDER REPUTATION ───────────────────────────────────────────────────────
    from app.services.sender_reputation_service import check_sender_reputation
    sender_rep_score, sender_rep_reasons = await check_sender_reputation(parsed.sender)
    from app.services.sender_reputation_service import check_domain_age
    _age_days, _ = await check_domain_age(parsed.sender_domain or '')
    # ─── PARALELNE ANALIZE ───────────────────────────────────────────────────
    # Sve analize se pokreću istovremeno — nema čekanja
    header_task = analyze_headers(parsed)
    text_result = analyze_text(
        subject=parsed.subject,
        body_plain=parsed.body_plain,
        body_html=parsed.body_html,
    )

    # URL i attachment analize — importuju se lazy da ne blokiraju startup
    url_task = _analyze_urls_safe(parsed.urls)
    attachment_task = _analyze_attachments_safe(parsed.attachments)

    header_result, url_result, attachment_results = await asyncio.gather(
        header_task,
        url_task,
        attachment_task,
    )
    header_result.domain_age_days = _age_days if _age_days >= 0 else None

    # ─── AGREGACIJA SKORA ────────────────────────────────────────────────────
    # Težinski prosek signala
    weights = {
        "header": 0.30,
        "text": 0.25,
        "url": 0.30,
        "attachment": 0.15,
    }

    max_attachment_score = max(
        (a.score for a in attachment_results), default=0
    )

    weighted_score = (
        header_result.score * weights["header"] +
        text_result.score * weights["text"] +
        url_result.score * weights["url"] +
        max_attachment_score * weights["attachment"] +
        sender_rep_score * 0.20  # ← novi signal
    )

    final_score = int(weighted_score)

    # ─── ULTRA STRICT RULES (CONTEXT-AWARE) ─────────────────────────────────
    # Balance between catching threats and avoiding false positives
    
    # 1. MALICIOUS URL → INSTANT 100
    if url_result.malicious_urls and len(url_result.malicious_urls) > 0:
        final_score = 100
        logger.warning(f"🚨 MALICIOUS URL → INSTANT 100: {url_result.malicious_urls}")
    
    # 2. SUSPICIOUS URL with context check
    elif url_result.suspicious_urls and len(url_result.suspicious_urls) > 0:
        # Context: If SPF+DKIM pass AND no phishing keywords AND URL score < 60
        # → Likely legitimate newsletter with tracking links, don't give instant 100
        if (header_result.spf_pass and header_result.dkim_pass and 
            text_result.score < 20 and url_result.score < 60):
            # Legitimate newsletter - use weighted score
            logger.info(f"✓ Suspicious URLs but legitimate context (SPF+DKIM pass, no keywords): {len(url_result.suspicious_urls)} URLs")
            final_score = max(final_score, url_result.score)
        else:
            # Real threat - suspicious URL with bad context
            final_score = 100
            logger.warning(f"🚨 SUSPICIOUS URL + BAD CONTEXT → INSTANT 100: {url_result.suspicious_urls[:3]}")
    
    # 3. SUSPICIOUS/MALICIOUS ATTACHMENT → INSTANT 100
    elif max_attachment_score >= 40:
        final_score = 100
        logger.warning(f"🚨 SUSPICIOUS ATTACHMENT → INSTANT 100: score={max_attachment_score}")
    
    # 4. Very high text score → 85
    elif text_result.score >= 80:
        final_score = max(final_score, 85)
    
    # 5. Display name spoofing + phishing keywords → 75
    elif header_result.display_name_spoofing and text_result.score >= 50:
        final_score = max(final_score, 75)
    
    # 6. SPF+DKIM fail WITH other suspicious signals → boost to SUMNJIV
    # Don't boost for pure auth fail (could be forwarded email or old email)
    # Only boost if there's additional context (keywords, suspicious domain, etc.)
    if (header_result.spf_pass is False and header_result.dkim_pass is False and 
        (text_result.score >= 15 or header_result.typosquatting_target or 
         header_result.display_name_spoofing or header_result.reply_to_mismatch)):
        final_score = max(final_score, 40)
        logger.info(f"⚠️ SPF+DKIM fail + suspicious context → minimum SUMNJIV (40)")
    
    final_score = min(final_score, 100)
    risk_level = EmailAnalysisResponse.score_to_risk(final_score)

    # ─── LLM OBJAŠNJENJE ─────────────────────────────────────────────────────
    explanation, advice = await _generate_explanation(
        risk_level=risk_level,
        risk_score=final_score,
        header_result=header_result,
        text_result=text_result,
        url_result=url_result,
        attachment_results=attachment_results,
        sender=parsed.sender,
        subject=parsed.subject,
    )

    processing_ms = int((time.time() - start_time) * 1000)

    return EmailAnalysisResponse(
        risk_level=risk_level,
        risk_score=final_score,
        header_analysis=header_result,
        text_analysis=text_result,
        url_analysis=url_result,
        attachment_results=attachment_results,
        explanation_sr=explanation,
        advice_sr=advice,
        processing_time_ms=processing_ms,
    )


# ─── SAFE WRAPPERS (dok se servisi ne implementiraju potpuno) ─────────────────

async def _analyze_urls_safe(urls: list[str]):
    """URL analiza — poziva URL service, graceful fallback."""
    try:
        from app.services.url_analysis import analyze_urls
        return await analyze_urls(urls)
    except ImportError:
        logger.warning("URL service nije dostupan, preskačem")
        from app.models.email_models import UrlAnalysisResult
        return UrlAnalysisResult(urls_found=urls)
    except Exception as e:
        logger.error(f"URL analiza pala: {e}")
        from app.models.email_models import UrlAnalysisResult
        return UrlAnalysisResult(urls_found=urls)


async def _analyze_attachments_safe(attachments: list[dict]):
    """Attachment analiza — poziva attachment service, graceful fallback."""
    try:
        from app.services.attachment_analysis import analyze_attachments
        return await analyze_attachments(attachments)
    except ImportError:
        logger.warning("Attachment service nije dostupan, preskačem")
        return []
    except Exception as e:
        logger.error(f"Attachment analiza pala: {e}")
        return []


# ─── LLM AGREGATOR ───────────────────────────────────────────────────────────

async def _generate_explanation(
    risk_level: RiskLevel,
    risk_score: int,
    header_result,
    text_result,
    url_result,
    attachment_results: list,
    sender: str = "",
    subject: str = "",
) -> tuple[str, str]:
    """
    Poziva LLM (Claude/OpenAI) da generiše objašnjenje na srpskom.
    Graceful fallback na rule-based objašnjenje.
    """
    try:
        from app.services.llm_service import generate_phishing_explanation
        return await generate_phishing_explanation(
            risk_level=risk_level,
            risk_score=risk_score,
            header_signals=header_result.suspicious_headers,
            text_keywords=text_result.matched_keywords,
            malicious_urls=url_result.malicious_urls,
            attachment_issues=[
                a.filename for a in attachment_results if a.score > 40
            ],
            sender=sender,
            subject=subject,
        )
    except Exception as e:
        logger.warning(f"LLM nije dostupan ({e}), koristim fallback")
        return _fallback_explanation(risk_level, risk_score, header_result, text_result)


def _fallback_explanation(risk_level, risk_score, header_result, text_result) -> tuple[str, str]:
    """Rule-based objašnjenje kada LLM nije dostupan."""
    reasons = []

    if header_result.suspicious_headers:
        reasons.extend(header_result.suspicious_headers[:2])
    if text_result.matched_keywords:
        kw = ", ".join(text_result.matched_keywords[:3])
        reasons.append(f"Detektovani sumnjivi sadržaj: {kw}")

    if risk_level == RiskLevel.DANGEROUS:
        explanation = (
            f"⚠️ Ova poruka je OPASNA (skor: {risk_score}/100). "
            + ("Razlozi: " + "; ".join(reasons) if reasons else "")
        )
        advice = (
            "Ne klikćite ni na jedan link. Ne otvarajte attachmente. "
            "Obrišite poruku i prijavite je kao phishing."
        )
    elif risk_level == RiskLevel.SUSPICIOUS:
        explanation = (
            f"⚠️ Ova poruka je SUMNJIVA (skor: {risk_score}/100). "
            + ("Razlozi: " + "; ".join(reasons) if reasons else "")
        )
        advice = (
            "Budite oprezni. Pre nego što kliknete na bilo šta, "
            "kontaktirajte pošiljaoca direktno putem drugog kanala."
        )
    else:
        explanation = f"✅ Ova poruka izgleda legitimno (skor: {risk_score}/100)."
        advice = "Nismo detektovali jasne znakove phishinga, ali uvek budite oprezni."

    return explanation, advice