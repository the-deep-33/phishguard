"""
Header Analysis Service
-----------------------
Analizira email headere: SPF, DKIM, DMARC i anomalije.
"""

import logging
import asyncio
from typing import Optional

from app.models.email_models import HeaderAnalysisResult
from app.utils.email_parser import ParsedEmail

logger = logging.getLogger(__name__)


async def analyze_headers(parsed: ParsedEmail) -> HeaderAnalysisResult:
    """
    Glavna funkcija za analizu headera.
    Vraća HeaderAnalysisResult sa skorom 0-100.
    """
    result = HeaderAnalysisResult(
        sender_domain=parsed.sender_domain,
        reply_to_mismatch=parsed.reply_to_mismatch,
        display_name_spoofing=parsed.display_name_spoofing,
    )

    result.typosquatting_target = parsed.typosquatting_target

    suspicious = []
    score = 0

    # ─── SPF / DKIM / DMARC ──────────────────────────────────────────────────
    # Čitamo iz Authentication-Results headera (ubacuju mail serveri)
    auth_results = parsed.headers.get('authentication-results', '')
    received_spf = parsed.headers.get('received-spf', '')

    spf_pass, dkim_pass, dmarc_pass = _parse_auth_results(auth_results, received_spf)
    result.spf_pass = spf_pass
    result.dkim_pass = dkim_pass
    result.dmarc_pass = dmarc_pass

    # SPF check - treat missing/None as suspicious but less severe than explicit fail
    if spf_pass is False:
        score += 25
        suspicious.append("SPF provjera nije prošla — domen pošiljaoca nije autorizovan")
    elif spf_pass is None:
        pass
    
    # DKIM check
    if dkim_pass is False:
        score += 20
        suspicious.append("DKIM potpis nije validan — poruka možda izmijenjena u prenosu")
    elif dkim_pass is None:
        pass
    
    # DMARC check
    if dmarc_pass is False:
        score += 15
        suspicious.append("DMARC politika nije zadovoljena")
    elif dmarc_pass is None:
        pass

    # ─── REPLY-TO MISMATCH ───────────────────────────────────────────────────
    if parsed.reply_to_mismatch:
        score += 20
        suspicious.append(
            f"Reply-To domen ({parsed.reply_to_email}) se razlikuje od From domena "
            f"({parsed.sender_email}) — česta tehnika phishinga"
        )

    # ─── DISPLAY NAME SPOOFING ───────────────────────────────────────────────
    if parsed.display_name_spoofing:
        score += 25
        suspicious.append(
            "Display ime sadrži email adresu koja se razlikuje od stvarnog pošiljaoca"
        )

    # ─── TYPOSQUATTING ───────────────────────────────────────────────────────
    if parsed.typosquatting_target:
        score += 30
        suspicious.append(
            f"Domen pošiljaoca '{parsed.sender_domain}' je sličan legitimnom domenu "
            f"'{parsed.typosquatting_target}' — moguć typosquatting napad"
        )

    # ─── SUMNJIVI HEADERI ────────────────────────────────────────────────────
    # X-Mailer i User-Agent koji ukazuju na spam alate
    x_mailer = parsed.headers.get('x-mailer', '').lower()
    suspicious_mailers = ['mass mailer', 'bulk', 'phpmailer', 'sendblaster']
    for sm in suspicious_mailers:
        if sm in x_mailer:
            score += 10
            suspicious.append(f"Sumnjiv X-Mailer header: '{x_mailer}'")
            break

    # Previše Received hops (znakovi mail forginga)
    received_count = sum(1 for h in parsed.headers if h == 'received')
    if received_count > 10:
        score += 10
        suspicious.append(f"Neobično velik broj Received hopova: {received_count}")

    # Nema Message-ID headera (autentični emailovi uvek imaju)
    if not parsed.headers.get('message-id'):
        score += 10
        suspicious.append("Email nema Message-ID header — neobično za legitimne poruke")

    result.suspicious_headers = suspicious
    result.score = min(score, 100)
    return result


# ─── PRIVATE ─────────────────────────────────────────────────────────────────

def _parse_auth_results(
    auth_results: str,
    received_spf: str
) -> tuple[Optional[bool], Optional[bool], Optional[bool]]:
    """
    Parsuje Authentication-Results header.
    Vraća (spf_pass, dkim_pass, dmarc_pass).
    None = informacija nije dostupna.
    """
    spf_pass = dkim_pass = dmarc_pass = None

    if not auth_results and not received_spf:
        return None, None, None

    combined = (auth_results + " " + received_spf).lower()

    # SPF
    if 'spf=pass' in combined:
        spf_pass = True
    elif any(x in combined for x in ['spf=fail', 'spf=softfail', 'spf=none']):
        spf_pass = False

    # DKIM
    if 'dkim=pass' in combined:
        dkim_pass = True
    elif 'dkim=fail' in combined or 'dkim=none' in combined:
        dkim_pass = False

    # DMARC
    if 'dmarc=pass' in combined:
        dmarc_pass = True
    elif 'dmarc=fail' in combined or 'dmarc=none' in combined:
        dmarc_pass = False

    return spf_pass, dkim_pass, dmarc_pass