"""
Attachment Analysis Service
----------------------------
Analizira attachment-e koristeći:
1. SHA256 hash → VirusTotal file lookup
2. olevba → Office macro analiza
3. MIME type mismatch detekcija

Instalacija oletools: pip install oletools
"""

import os
import io
import asyncio
import hashlib
import logging
import tempfile
from pathlib import Path

import httpx

from app.models.email_models import AttachmentAnalysisResult

logger = logging.getLogger(__name__)

VIRUSTOTAL_API = "https://www.virustotal.com/api/v3"

# Office ekstenzije koje mogu sadržati makroe
OFFICE_EXTENSIONS = {'.doc', '.docx', '.docm', '.xls', '.xlsx', '.xlsm',
                     '.ppt', '.pptx', '.pptm', '.rtf', '.vba', '.xlsb'}

# Ekstenzije koje su inherentno rizične
HIGH_RISK_EXTENSIONS = {'.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js',
                        '.jar', '.msi', '.dll', '.scr', '.com', '.hta'}

# MIME type mismatch mapa — ekstenzija -> očekivani MIME prefiks
EXPECTED_MIME = {
    '.pdf': 'application/pdf',
    '.doc': 'application/msword',
    '.docx': 'application/vnd.openxmlformats',
    '.xls': 'application/vnd.ms-excel',
    '.xlsx': 'application/vnd.openxmlformats',
    '.zip': 'application/zip',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
}


async def analyze_attachments(attachments: list[dict]) -> list[AttachmentAnalysisResult]:
    """
    Analizira sve attachment-e paralelno.
    attachments: lista dict-ova {'filename', 'content_type', 'data': bytes, 'sha256', 'size_bytes'}
    """
    if not attachments:
        return []

    tasks = [analyze_single_attachment(att) for att in attachments]
    return await asyncio.gather(*tasks)


async def analyze_single_attachment(att: dict) -> AttachmentAnalysisResult:
    """Analizira jedan attachment."""
    filename = att.get("filename", "unknown")
    content_type = att.get("content_type", "")
    data: bytes = att.get("data", b"")
    sha256 = att.get("sha256") or hashlib.sha256(data).hexdigest()

    result = AttachmentAnalysisResult(
        filename=filename,
        content_type=content_type,
        sha256=sha256,
    )

    score = 0
    ext = Path(filename).suffix.lower()

    # ─── HIGH RISK EXTENSION ─────────────────────────────────────────────────
    if ext in HIGH_RISK_EXTENSIONS:
        score += 60
        result.macro_indicators.append(f"Izvršna ekstenzija: {ext}")

    # ─── MIME MISMATCH ───────────────────────────────────────────────────────
    if ext in EXPECTED_MIME:
        expected = EXPECTED_MIME[ext]
        if content_type and not content_type.startswith(expected):
            result.mime_mismatch = True
            score += 20
            result.macro_indicators.append(
                f"MIME type mismatch: {content_type} != {expected}"
            )

    # ─── VIRUSTOTAL HASH LOOKUP ───────────────────────────────────────────────
    vt_key = os.getenv("VIRUSTOTAL_API_KEY")
    if vt_key and sha256:
        try:
            vt_malicious, vt_info = await _vt_file_lookup(sha256, vt_key)
            result.vt_malicious = vt_malicious
            if vt_malicious:
                score += 80
                result.macro_indicators.append(
                    f"VirusTotal: detektovan kao maliciozni ({vt_info})"
                )
        except Exception as e:
            logger.warning(f"VT hash lookup greška za {filename}: {e}")

    # ─── OLEVBA MAKRO ANALIZA ─────────────────────────────────────────────────
    if ext in OFFICE_EXTENSIONS and data:
        try:
            macro_result = await asyncio.get_event_loop().run_in_executor(
                None, _run_olevba, data, filename
            )
            result.has_macros = macro_result["has_macros"]
            result.macro_indicators.extend(macro_result["indicators"])
            result.macro_code_preview = macro_result.get("code_preview", [])

            if macro_result["has_macros"]:
                score += 30
            if macro_result["auto_exec"]:
                score += 40
                result.macro_indicators.append("⚠️ Auto-exec makro — pokreće se automatski!")
            if macro_result["suspicious_keywords"]:
                score += 20

        except Exception as e:
            logger.warning(f"olevba greška za {filename}: {e}")

    result.score = min(score, 100)
    return result


# ─── OLEVBA ──────────────────────────────────────────────────────────────────

def _run_olevba(data: bytes, filename: str) -> dict:
    """
    Pokreće olevba analizu u thread executoru (blocking IO).
    Vraća dict sa rezultatima.
    """
    result = {
        "has_macros": False,
        "auto_exec": False,
        "suspicious_keywords": [],
        "indicators": [],
    }

    try:
        from oletools.olevba import VBA_Parser, TYPE_OLE, TYPE_OpenXML

        with tempfile.NamedTemporaryFile(suffix=Path(filename).suffix, delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name

        try:
            vba_parser = VBA_Parser(tmp_path)

            if vba_parser.detect_vba_macros():
                result["has_macros"] = True
                result["indicators"].append("Dokument sadrži VBA makroe")

                # Analiza makroa
                for (filename_in, stream_path, vba_filename, vba_code) in vba_parser.extract_macros():
                    # Auto-exec keywords
                    auto_exec_keywords = [
                        'AutoOpen', 'AutoClose', 'AutoExec', 'AutoNew',
                        'Document_Open', 'Workbook_Open', 'Shell', 'WScript'
                    ]
                    for kw in auto_exec_keywords:
                        if kw.lower() in vba_code.lower():
                            result["auto_exec"] = True
                            result["indicators"].append(f"Auto-exec: {kw}")

                    # Sumnjivi API pozivi
                    suspicious_apis = [
                        'CreateObject', 'Shell', 'WScript.Shell',
                        'powershell', 'cmd.exe', 'URLDownloadToFile',
                        'environ', 'GetTempPath', 'base64',
                    ]
                    for api in suspicious_apis:
                        if api.lower() in vba_code.lower():
                            result["suspicious_keywords"].append(api)
                            result["indicators"].append(f"Sumnjiv API: {api}")
                    if vba_code and not result.get("code_preview"):
                        preview_lines = [
                            l.strip() for l in vba_code.splitlines()
                            if l.strip()
                            and not l.strip().startswith("'")           # komentari
                            and not l.strip().startswith("Attribute ")  # VB metadata
                            and not l.strip().startswith("Option ")     # Option Explicit itd.
                        ][:5]
                        result["code_preview"] = preview_lines

                # Olevba type_analysis za viši nivo
                try:
                    analysis = vba_parser.analyze_macros()
                    for kw_type, keyword, description in analysis:
                        if kw_type in ('AutoExec', 'Suspicious', 'IOC'):
                            result["indicators"].append(f"{kw_type}: {keyword} — {description}")
                except Exception:
                    pass

        finally:
            os.unlink(tmp_path)

    except ImportError:
        logger.warning("oletools nije instaliran — preskačem macro analizu")
        result["indicators"].append("⚠️ oletools nije dostupan za analizu")
    except Exception as e:
        logger.warning(f"olevba greška: {e}")

    result["code_preview"] = result.get("code_preview", [])
    return result


# ─── VIRUSTOTAL FILE LOOKUP ───────────────────────────────────────────────────

async def _vt_file_lookup(sha256: str, api_key: str) -> tuple[bool, str]:
    """
    Lookup SHA256 hash na VirusTotal.
    Vraća (is_malicious, info_string).
    """
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(
            f"{VIRUSTOTAL_API}/files/{sha256}",
            headers={"x-apikey": api_key}
        )

        if response.status_code == 404:
            return False, "hash nije u VT bazi"

        if response.status_code == 200:
            data = response.json()
            stats = data.get("data", {}).get("attributes", {}).get(
                "last_analysis_stats", {}
            )
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = sum(stats.values()) or 1

            if malicious > 0:
                return True, f"{malicious}/{total} skenera"
            if suspicious > 3:
                return True, f"{suspicious}/{total} skenera (suspicious)"

        return False, ""
