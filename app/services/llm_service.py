"""
LLM Service
-----------
Claude / OpenAI integracija za generisanje objašnjenja na srpskom.
Konfiguriši u .env: ANTHROPIC_API_KEY ili OPENAI_API_KEY
"""

import logging
import os
from typing import Optional

from app.models.email_models import RiskLevel

logger = logging.getLogger(__name__)


SYSTEM_PROMPT = """Ti si PhishGuard asistent — sistem za zaštitu korisnika od phishing napada.
Analiziraš email signale i generišeš JASNA, RAZUMLJIVA objašnjenja na srpskom jeziku.

Pravila:
- Uvek odgovaraj na srpskom (latinica)
- Budi jasan i konkretan, bez tehničkog žargona
- Ne budi alarmantičan, ali budi direktan
- Daj praktičan savet šta korisnik treba da uradi
- Maksimalno 3-4 rečenice za objašnjenje, 2 rečenice za savet
- Odgovor mora biti JSON sa poljima: explanation i advice
"""


async def generate_phishing_explanation(
    risk_level: RiskLevel,
    risk_score: int,
    header_signals: list[str],
    text_keywords: list[str],
    malicious_urls: list[str],
    attachment_issues: list[str],
    sender: str = "",
    subject: str = "",
) -> tuple[str, str]:
    """
    Generiše objašnjenje na srpskom koristeći LLM.
    Pokušava Claude prvo, pa OpenAI kao fallback.
    """
    prompt = _build_prompt(
        risk_level=risk_level,
        risk_score=risk_score,
        header_signals=header_signals,
        text_keywords=text_keywords,
        malicious_urls=malicious_urls,
        attachment_issues=attachment_issues,
        sender=sender,
        subject=subject,
    )

    # Pokušaj Claude
    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    if anthropic_key:
        try:
            return await _call_anthropic(prompt, anthropic_key)
        except Exception as e:
            logger.warning(f"Anthropic API greška: {e}, pokušavam OpenAI")

    # Fallback na OpenAI
    openai_key = os.getenv("OPENAI_API_KEY")
    if openai_key:
        try:
            return await _call_openai(prompt, openai_key)
        except Exception as e:
            logger.warning(f"OpenAI API greška: {e}")

    raise RuntimeError("Nijedan LLM API nije dostupan")


# ─── PROMPT BUILDER ──────────────────────────────────────────────────────────

def _build_prompt(
    risk_level: RiskLevel,
    risk_score: int,
    header_signals: list[str],
    text_keywords: list[str],
    malicious_urls: list[str],
    attachment_issues: list[str],
    sender: str,
    subject: str,
) -> str:
    risk_labels = {
        RiskLevel.SAFE: "BEZBEDAN",
        RiskLevel.SUSPICIOUS: "SUMNJIV",
        RiskLevel.DANGEROUS: "OPASAN",
    }

    signals_text = ""
    if header_signals:
        signals_text += f"\nHeader problemi:\n" + "\n".join(f"  - {s}" for s in header_signals)
    if text_keywords:
        signals_text += f"\nDetektovane phishing fraze:\n" + "\n".join(f"  - {k}" for k in text_keywords[:5])
    if malicious_urls:
        signals_text += f"\nMaliciozni URL-ovi:\n" + "\n".join(f"  - {u}" for u in malicious_urls[:3])
    if attachment_issues:
        signals_text += f"\nSumnjivi attachmenti:\n" + "\n".join(f"  - {a}" for a in attachment_issues)

    return f"""Analiziraj sledeće signale za email i generiši objašnjenje na srpskom.

Email info:
- Pošiljalac: {sender or 'nepoznato'}
- Naslov: {subject or 'nepoznato'}
- Risk level: {risk_labels[risk_level]} (skor: {risk_score}/100)

Detektovani signali:{signals_text if signals_text else ' Nema posebnih signala.'}

Generiši odgovor kao JSON:
{{
  "explanation": "Objašnjenje zašto je email {risk_labels[risk_level].lower()} (2-4 rečenice na srpskom)",
  "advice": "Šta korisnik treba da uradi (1-2 rečenice na srpskom)"
}}

Odgovor mora biti validan JSON, bez markdown formatiranja."""


# ─── API CALLS ───────────────────────────────────────────────────────────────

async def _call_anthropic(prompt: str, api_key: str) -> tuple[str, str]:
    """Poziva Anthropic Claude API."""
    import anthropic

    client = anthropic.AsyncAnthropic(api_key=api_key)
    message = await client.messages.create(
        model="claude-opus-4-5-20251101",
        max_tokens=500,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}]
    )

    response_text = message.content[0].text
    return _parse_llm_response(response_text)


async def _call_openai(prompt: str, api_key: str) -> tuple[str, str]:
    """Poziva OpenAI API."""
    from openai import AsyncOpenAI
    import json

    client = AsyncOpenAI(api_key=api_key)
    response = await client.chat.completions.create(
        model="gpt-4o-mini",
        max_tokens=500,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        response_format={"type": "json_object"},
    )

    response_text = response.choices[0].message.content
    return _parse_llm_response(response_text)


def _parse_llm_response(response_text: str) -> tuple[str, str]:
    """Parsuje JSON odgovor LLM-a."""
    import json
    import re

    # Pokušaj direktno JSON parsovanje
    try:
        data = json.loads(response_text)
        return data.get("explanation", ""), data.get("advice", "")
    except json.JSONDecodeError:
        pass

    # Pokušaj izvući JSON iz markdown bloka
    match = re.search(r'```(?:json)?\s*(\{.*?\})\s*```', response_text, re.DOTALL)
    if match:
        try:
            data = json.loads(match.group(1))
            return data.get("explanation", ""), data.get("advice", "")
        except json.JSONDecodeError:
            pass

    # Fallback — vrati ceo tekst kao explanation
    logger.warning("Ne mogu da parsovanjem LLM JSON odgovor, koristim raw tekst")
    return response_text[:300], "Budite oprezni sa ovom porukom."
