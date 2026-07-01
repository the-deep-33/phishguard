"""
Email Parser Utility
--------------------
Parsuje raw .eml fajlove ili strukturovane podatke iz Gmail JS API-ja.
Ekstraktuje: headers, body, URLs, attachments.
"""

import re
import email
import email.policy
import hashlib
import base64
import logging
from email.message import Message
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# ─── URL EXTRACTION ──────────────────────────────────────────────────────────

URL_REGEX = re.compile(
    r'https?://[^\s<>"\')\]}]+',
    re.IGNORECASE
)

HREF_REGEX = re.compile(
    r'href=["\']?(https?://[^"\'>\s]+)',
    re.IGNORECASE
)


def extract_urls(text: str) -> list[str]:
    """Ekstraktuje sve URL-ove iz teksta i HTML-a."""
    urls = set()
    urls.update(URL_REGEX.findall(text))
    urls.update(HREF_REGEX.findall(text))
    # Očisti trailing punctuation
    cleaned = []
    for url in urls:
        url = re.sub(r'[.,;!?)\]>]+$', '', url)
        try:
            parsed = urlparse(url)
            if parsed.scheme and parsed.netloc:
                cleaned.append(url)
        except Exception:
            pass
    return list(set(cleaned))


# ─── HEADER PARSING ──────────────────────────────────────────────────────────

def parse_sender(sender_str: Optional[str]) -> tuple[str, str]:
    """
    Parsuje 'Display Name <email@domain.com>' u (display_name, email).
    Returns ('', '') ako nije moguće parsovati.
    """
    if not sender_str:
        return ('', '')
    match = re.match(r'^(.*?)\s*<([^>]+)>$', sender_str.strip())
    if match:
        return (match.group(1).strip().strip('"'), match.group(2).strip())
    # Samo email bez display name
    if '@' in sender_str:
        return ('', sender_str.strip())
    return ('', '')


def extract_domain(email_addr: str) -> Optional[str]:
    """Izvlači domen iz email adrese."""
    if '@' in email_addr:
        return email_addr.split('@')[-1].lower().strip('>')
    return None


def detect_display_name_spoofing(sender_str: str) -> bool:
    """
    Detekcija kada display name sadrži email adresu koja se razlikuje od stvarnog senderа.
    Primer: 'support@paypal.com <phisher@evil.com>'
    """
    display_name, actual_email = parse_sender(sender_str)
    if not display_name:
        return False
    # Da li display name izgleda kao email adresa?
    if re.search(r'[\w.+-]+@[\w.-]+\.\w+', display_name):
        spoofed_domain = extract_domain(display_name)
        actual_domain = extract_domain(actual_email)
        if spoofed_domain and actual_domain and spoofed_domain != actual_domain:
            return True
    return False


def detect_typosquatting(domain: str, trusted_domains: list[str]) -> Optional[str]:
    """
    Prosta Levenshtein detekcija typosquattinga.
    Vraća ime legitimnog domena ako je sličnost visoka.
    """
    def levenshtein(a: str, b: str) -> int:
        if len(a) < len(b):
            return levenshtein(b, a)
        if not b:
            return len(a)
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a):
            curr = [i + 1]
            for j, cb in enumerate(b):
                curr.append(min(prev[j + 1] + 1, curr[j] + 1,
                                prev[j] + (ca != cb)))
            prev = curr
        return prev[-1]

    # Isključi institucionalne domene — ne proveravaj .ac.rs, .gov.rs, .edu itd.
    INSTITUTIONAL_SUFFIXES = {
        '.ac.rs', '.gov.rs', '.edu.rs', '.org.rs',
        '.ac.uk', '.gov.uk', '.edu', '.gov', '.mil',
        '.edu.hr', '.gov.hr', '.ac.ba', '.gov.ba',
    }
    domain_lower = domain.lower()
    for suffix in INSTITUTIONAL_SUFFIXES:
        if domain_lower.endswith(suffix):
            return None

    # Uzmi registrovani domen — za matf.bg.ac.rs uzmi bg.ac.rs, ne matf
    def get_registered_domain(d: str) -> str:
        parts = d.split('.')
        # Multi-level public sufiks (.ac.rs, .gov.rs itd.)
        if len(parts) >= 3 and f".{parts[-2]}.{parts[-1]}" in {
            '.ac.rs', '.gov.rs', '.edu.rs', '.co.rs', '.org.rs',
            '.ac.uk', '.gov.uk', '.co.uk',
        }:
            return f"{parts[-3]}.{parts[-2]}.{parts[-1]}"
        if len(parts) >= 2:
            return f"{parts[-2]}.{parts[-1]}"
        return d

    reg_domain = get_registered_domain(domain)
    domain_base = reg_domain.split('.')[0].lower()

    for trusted in trusted_domains:
        trusted_base = trusted.split('.')[0].lower()

        # Isti domen — nije typosquatting
        if domain_base == trusted_base:
            return None

        # Preskoči kratke baze (3 slova ili manje) — previše false positive
        if len(domain_base) <= 3 or len(trusted_base) <= 3:
            continue

        dist = levenshtein(domain_base, trusted_base)

        # Threshold zavisi od dužine — kraći domeni su stroži
        if len(domain_base) <= 5 and dist == 1:
            return trusted
        if len(domain_base) > 5 and dist <= 2:
            return trusted

    return None


# ─── MAIN PARSER ─────────────────────────────────────────────────────────────

TRUSTED_DOMAINS = [
    "paypal.com", "microsoft.com", "google.com", "apple.com",
    "amazon.com", "facebook.com", "instagram.com", "linkedin.com",
    "raiffeisenbank.rs", "unicreditbank.rs", "kombank.com",
    "mts.rs", "telekom.rs", "posta.rs", "mup.gov.rs", "gov.rs",
]


class ParsedEmail:
    """Rezultat parsovanja emaila - spreman za analizu."""

    def __init__(self):
        self.subject: str = ""
        self.sender: str = ""
        self.sender_email: str = ""
        self.sender_domain: str = ""
        self.display_name: str = ""
        self.reply_to: str = ""
        self.reply_to_email: str = ""
        self.recipients: list[str] = []
        self.body_plain: str = ""
        self.body_html: str = ""
        self.headers: dict[str, str] = {}
        self.urls: list[str] = []
        self.attachments: list[dict] = []
        # Flags
        self.reply_to_mismatch: bool = False
        self.display_name_spoofing: bool = False
        self.typosquatting_target: Optional[str] = None


def parse_raw_eml(raw_eml: str) -> ParsedEmail:
    """Parsuje raw .eml string."""
    result = ParsedEmail()
    try:
        msg: Message = email.message_from_string(
            raw_eml,
            policy=email.policy.default
        )
        result.subject = str(msg.get('subject', ''))
        result.sender = str(msg.get('from', ''))
        result.reply_to = str(msg.get('reply-to', ''))

        # Headers kao dict
        result.headers = {k.lower(): str(v) for k, v in msg.items()}

        _process_sender(result)
        _process_reply_to(result)
        _extract_body(msg, result)
        _extract_attachments(msg, result)

    except Exception as e:
        logger.error(f"Greška pri parsovanju EML-a: {e}")

    return result


def parse_structured(
    subject: str = "",
    sender: str = "",
    reply_to: str = "",
    body_plain: str = "",
    body_html: str = "",
    headers_raw: dict = None,
    attachments: list = None,
) -> ParsedEmail:
    """Parsuje već strukturovane podatke (iz Gmail API / DOM)."""
    result = ParsedEmail()
    result.subject = subject or ""
    result.sender = sender or ""
    result.reply_to = reply_to or ""
    result.body_plain = body_plain or ""
    result.body_html = body_html or ""
    result.headers = {k.lower(): v for k, v in (headers_raw or {}).items()}

    _process_sender(result)
    _process_reply_to(result)

    # Ekstraktuj URL-ove iz body-ja
    combined_text = result.body_plain + " " + result.body_html
    result.urls = extract_urls(combined_text)

    # Attachments iz strukturovanih podataka
    for att in (attachments or []):
        try:
            if not attachment.data_base64:
                continue
            data = base64.b64decode(att.data_base64)
            sha256 = hashlib.sha256(data).hexdigest()
            result.attachments.append({
                "filename": att.filename,
                "content_type": att.content_type,
                "data": data,
                "sha256": sha256,
                "size_bytes": att.size_bytes,
            })
        except Exception as e:
            logger.warning(f"Ne mogu da procesiram attachment {att.filename}: {e}")

    return result


# ─── PRIVATE HELPERS ─────────────────────────────────────────────────────────

def _process_sender(result: ParsedEmail):
    display_name, sender_email = parse_sender(result.sender)
    result.display_name = display_name
    result.sender_email = sender_email
    result.sender_domain = extract_domain(sender_email) or ""
    result.display_name_spoofing = detect_display_name_spoofing(result.sender)
    result.typosquatting_target = detect_typosquatting(
        result.sender_domain, TRUSTED_DOMAINS
    )


def _process_reply_to(result: ParsedEmail):
    if not result.reply_to:
        return
    _, reply_email = parse_sender(result.reply_to)
    result.reply_to_email = reply_email
    reply_domain = extract_domain(reply_email) or ""
    sender_domain = result.sender_domain
    if reply_domain and sender_domain and reply_domain != sender_domain:
        result.reply_to_mismatch = True


def _extract_body(msg: Message, result: ParsedEmail):
    """Rekurzivno prolazi kroz email delove i skuplja text/plain i text/html."""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype == 'text/plain':
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or 'utf-8'
                        result.body_plain += payload.decode(charset, errors='replace')
                except Exception:
                    pass
            elif ctype == 'text/html':
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or 'utf-8'
                        result.body_html += payload.decode(charset, errors='replace')
                except Exception:
                    pass
    else:
        ctype = msg.get_content_type()
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or 'utf-8'
                content = payload.decode(charset, errors='replace')
                if ctype == 'text/plain':
                    result.body_plain = content
                elif ctype == 'text/html':
                    result.body_html = content
        except Exception as e:
            logger.warning(f"Ne mogu da dekodujam body: {e}")

    combined = result.body_plain + " " + result.body_html
    result.urls = extract_urls(combined)


def _extract_attachments(msg: Message, result: ParsedEmail):
    """Ekstraktuje attachment-e iz email-a."""
    for part in msg.walk():
        disposition = str(part.get('Content-Disposition', ''))
        if 'attachment' in disposition or part.get_filename():
            filename = part.get_filename() or 'unknown'
            content_type = part.get_content_type()
            try:
                data = part.get_payload(decode=True)
                if data:
                    sha256 = hashlib.sha256(data).hexdigest()
                    result.attachments.append({
                        "filename": filename,
                        "content_type": content_type,
                        "data": data,
                        "sha256": sha256,
                        "size_bytes": len(data),
                    })
            except Exception as e:
                logger.warning(f"Ne mogu da procesiram {filename}: {e}")
