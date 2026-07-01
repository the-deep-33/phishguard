"""
Sender Reputation Service
--------------------------
Proverava reputaciju pošiljaoca kombinujući:
1. IPQualityScore API — fraud score, spam traps, disposable email
2. WHOIS — starost domena (mladi domeni = sumnjivi)
3. Tranco lista — top 100k legitimnih domena

Konfiguriši u .env: IPQUALITYSCORE_API_KEY
"""

import os
import asyncio
import logging
import re
from datetime import datetime, timezone
from functools import lru_cache
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

IPQS_API = "https://ipqualityscore.com/api/json/email"

# ─── TRANCO LISTA ────────────────────────────────────────────────────────────
# Top legitimni domeni — učitavaju se jednom u memoriju
_TRANCO_DOMAINS: set[str] = set()
_TRANCO_LOADED = False

def _load_tranco_inline() -> set[str]:
    """
    Hardkodovani top 500 legitimnih domena kao fallback.
    Za produkciju: preuzmi sa https://tranco-list.eu/download/latest/1M
    """
    return {
        # Tech giants
        'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'instagram.com',
        'linkedin.com', 'microsoft.com', 'apple.com', 'amazon.com', 'netflix.com',
        'github.com', 'stackoverflow.com', 'reddit.com', 'wikipedia.org',
        'whatsapp.com', 'telegram.org', 'discord.com', 'slack.com', 'zoom.us',
        # Email providers
        'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'protonmail.com',
        'icloud.com', 'mail.com', 'gmx.com', 'live.com',
        # Google services
        'accounts.google.com', 'myaccount.google.com', 'drive.google.com',
        'docs.google.com', 'maps.google.com', 'play.google.com',
        'googleapis.com', 'gstatic.com', 'googleusercontent.com',
        'googleadservices.com', 'googlesyndication.com', 'doubleclick.net',
        # Microsoft services
        'office.com', 'office365.com', 'microsoftonline.com', 'live.com',
        'windowsupdate.com', 'azurewebsites.net', 'azure.com',
        # Finance global
        'paypal.com', 'stripe.com', 'visa.com', 'mastercard.com',
        'americanexpress.com', 'wise.com', 'revolut.com',
        # Srpske banke i servisi
        'raiffeisenbank.rs', 'unicreditbank.rs', 'kombank.com',
        'intesasanpaolo.rs', 'nbs.rs', 'posta.rs', 'gov.rs',
        'mts.rs', 'telekom.rs', 'a1.rs', 'sbb.rs',
        'kupindo.com', 'kp.rs', 'halo.rs', 'oglasi.rs',
        'alo.rs', 'blic.rs', 'novosti.rs', 'b92.net',
        'rts.rs', 'n1info.com', 'telegraf.rs',
        # HR/BA servisi
        'njuskalo.hr', 'oglasnik.hr', 'hrt.hr', 'index.hr',
        'klix.ba', 'avaz.ba', 'oslobodjenje.ba',
        # E-commerce
        'ebay.com', 'etsy.com', 'shopify.com', 'aliexpress.com',
        'booking.com', 'airbnb.com', 'tripadvisor.com',
        # CDN i infrastruktura
        'cloudflare.com', 'cloudfront.net', 'fastly.net',
        'akamai.net', 'akamaized.net', 'azureedge.net',
        # Newsletteri
        'morningbrew.com', 'substack.com', 'mailchimp.com',
        'sendgrid.net', 'constantcontact.com', 'klaviyo.com',
        'list-manage.com', 'campaign-archive.com',
        # Delivery servisi
        'dhl.com', 'fedex.com', 'ups.com', 'dpd.com',
        'gls-group.eu', 'postserbia.com',
    }


@lru_cache(maxsize=1)
def get_tranco_domains() -> set[str]:
    """Vraća set Tranco domena (keširan u memoriji)."""
    global _TRANCO_LOADED
    
    # Pokušaj učitati iz lokalnog fajla ako postoji
    tranco_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'tranco_top100k.txt')
    if os.path.exists(tranco_path):
        try:
            with open(tranco_path, 'r') as f:
                domains = set(line.strip().lower() for line in f if line.strip())
            logger.info(f"✅ Tranco lista učitana: {len(domains)} domena")
            return domains
        except Exception as e:
            logger.warning(f"Ne mogu da učitam Tranco fajl: {e}")
    
    # Fallback na inline listu
    domains = _load_tranco_inline()
    logger.info(f"Koristim inline Tranco listu: {len(domains)} domena")
    return domains


def _get_base_domain(hostname: str) -> str:
    """Vraća base domain (npr. 'google.com' iz 'mail.google.com')."""
    parts = hostname.lower().split('.')
    if len(parts) >= 2:
        return '.'.join(parts[-2:])
    return hostname.lower()


def is_trusted_domain(email_or_domain: str) -> bool:
    """Proverava da li je domen u Tranco listi."""
    # Izvuci domen iz email adrese
    if '@' in email_or_domain:
        domain = email_or_domain.split('@')[-1].lower().strip()
    else:
        domain = email_or_domain.lower().strip()
    
    tranco = get_tranco_domains()
    base = _get_base_domain(domain)
    
    return domain in tranco or base in tranco


# ─── IPQUALITYSCORE ──────────────────────────────────────────────────────────

async def check_ipqs_email(email: str, api_key: str) -> dict:
    """
    Proverava email na IPQualityScore.
    Vraća dict sa fraud_score, disposable, spam_trap, itd.
    """
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            response = await client.get(
                f"{IPQS_API}/{api_key}/{email}",
                params={
                    "strictness": 1,
                    "abuse_strictness": 1,
                }
            )
            if response.status_code == 200:
                data = response.json()
                if data.get("success"):
                    return data
                else:
                    logger.warning(f"IPQS greška: {data.get('message')}")
    except Exception as e:
        logger.warning(f"IPQS API poziv pao: {e}")
    
    return {}


# ─── WHOIS PROVERA ────────────────────────────────────────────────────────────

async def check_domain_age(domain: str) -> tuple[int, str]:
    """
    Proverava starost domena koristeći python-whois.
    Vraća (starost_u_danima, info_string).
    -1 = nije dostupno
    """
    try:
        import whois
        loop = asyncio.get_event_loop()
        
        def _whois_query():
            return whois.whois(domain)
        
        info = await loop.run_in_executor(None, _whois_query)
        
        creation_date = info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        if creation_date:
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - creation_date).days
            return age_days, f"Domen star {age_days} dana (kreiran {creation_date.strftime('%Y-%m-%d')})"
        
    except ImportError:
        logger.warning("python-whois nije instaliran — pip install python-whois")
    except Exception as e:
        logger.debug(f"WHOIS greška za {domain}: {e}")
    
    return -1, "Starost domena nije dostupna"


# ─── GLAVNI SERVIS ────────────────────────────────────────────────────────────

async def check_sender_reputation(sender: str) -> tuple[int, list[str]]:
    """
    Kompletna provera reputacije pošiljaoca.
    
    Tier 1: Tranco lista — poznati legitimni domen = score 0, kraj
    Tier 2: WHOIS starost — stari domeni blokiraju heuristiku
    Tier 3: IPQualityScore — fraud signal
    Tier 4: Heuristike — samo ako API nije dao čist signal
    
    Vraća: (risk_score 0-100, lista razloga)
    """
    if not sender:
        return 0, []

    email_match = re.search(r'<([^>]+)>', sender)
    email = email_match.group(1) if email_match else sender

    if '@' not in email:
        return 0, []

    domain = email.split('@')[-1].lower().strip()
    base_domain = _get_base_domain(domain)

    score = 0
    reasons = []

    # ── TIER 1: TRANCO ────────────────────────────────────────────────────────
    # Poznati legitimni domen — završavamo odmah, nema smisla dalje proveravati
    if is_trusted_domain(email):
        logger.info(f"✅ Trusted domen (Tranco): {domain}")
        return 0, [f"Poznati legitimni domen: {domain}"]

    # ── TIER 2: WHOIS STAROST ─────────────────────────────────────────────────
    # Starost domena je najjači signal — phishing domeni su skoro uvek mladi.
    # Ako je domen star > 1 godinu, drastično ograničavamo moć heuristike.
    age_days, age_info = await check_domain_age(base_domain)
    domain_age_known = age_days >= 0
    domain_is_old = domain_age_known and age_days > 365

    if domain_age_known:
        if age_days < 30:
            score += 60
            reasons.append(f"Veoma mlad domen — samo {age_days} dana star")
        elif age_days < 180:
            score += 30
            reasons.append(f"Relativno nov domen — {age_days} dana star")
        elif age_days < 365:
            score += 10
            reasons.append(f"Domen mlađi od godinu dana — {age_days} dana")
        else:
            logger.info(f"Domen {domain} star {age_days} dana — u redu")

    # ── TIER 3: IPQUALITYSCORE ────────────────────────────────────────────────
    ipqs_fraud_score = 0
    ipqs_checked = False
    ipqs_key = os.getenv("IPQUALITYSCORE_API_KEY")

    if ipqs_key:
        ipqs_data = await check_ipqs_email(email, ipqs_key)

        if ipqs_data:
            ipqs_checked = True
            ipqs_fraud_score = ipqs_data.get("fraud_score", 0)
            disposable = ipqs_data.get("disposable", False)
            spam_trap = ipqs_data.get("spam_trap_score", "none")
            recent_abuse = ipqs_data.get("recent_abuse", False)
            dns_valid = ipqs_data.get("dns_valid", True)

            logger.info(f"IPQS za {email}: fraud={ipqs_fraud_score}, disposable={disposable}, spam_trap={spam_trap}")

            if ipqs_fraud_score >= 85:
                score += 80
                reasons.append(f"IPQualityScore: visok fraud skor ({ipqs_fraud_score}/100)")
            elif ipqs_fraud_score >= 60:
                score += 50
                reasons.append(f"IPQualityScore: povišen fraud skor ({ipqs_fraud_score}/100)")
            elif ipqs_fraud_score >= 30:
                score += 20
                reasons.append(f"IPQualityScore: blago sumnjiv ({ipqs_fraud_score}/100)")

            if disposable:
                score += 40
                reasons.append("Disposable/privremena email adresa")

            if spam_trap in ("high", "critical"):
                score += 60
                reasons.append(f"Email označen kao spam trap ({spam_trap})")
            elif spam_trap == "medium":
                score += 30
                reasons.append("Email možda spam trap")

            if recent_abuse:
                score += 35
                reasons.append("Skorašnja zloupotreba detektovana")

            if not dns_valid:
                score += 25
                reasons.append("DNS nije validan za ovaj domen")

    # ── TIER 4: HEURISTIKE ────────────────────────────────────────────────────
    # Heuristike su poslednji resort i imaju ograničenu moć kada API daje čist signal.
    #
    # api_says_safe = True kada:
    #   - WHOIS potvrđuje da je domen star > 1 godinu, I
    #   - IPQS fraud score je nizak (ili IPQS nije konfigurisan)
    #
    # U tom slučaju: brand matching i TLD provera mogu dodati max 15 poena ukupno.
    # Bez API podataka: heuristike idu punom snagom.

    ipqs_says_safe = not ipqs_checked or ipqs_fraud_score < 30
    api_says_safe = domain_is_old and ipqs_says_safe
    heuristic_cap = 15 if api_says_safe else (30 if domain_age_known else 100)

    heuristic_score = 0
    heuristic_reasons = []

    # Visoko rizični TLD-ovi
    high_risk_tlds = {'.ru', '.cn', '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top'}
    domain_tld = '.' + domain.split('.')[-1]
    if domain_tld in high_risk_tlds:
        heuristic_score += 30
        heuristic_reasons.append(f"Visoko rizični TLD za email: {domain_tld}")

    # Brand impersonation
    brand_targets = {
        'paypal': 'paypal.com', 'microsoft': 'microsoft.com',
        'google': 'google.com', 'apple': 'apple.com',
        'amazon': 'amazon.com', 'netflix': 'netflix.com',
        'raiffeisen': 'raiffeisenbank.rs', 'unicredit': 'unicreditbank.rs',
        'kombank': 'kombank.com', 'intesa': 'intesasanpaolo.rs',
        'posta': 'posta.rs', 'mts': 'mts.rs', 'telekom': 'telekom.rs',
    }

    for brand, legitimate in brand_targets.items():
        if brand in domain and base_domain != _get_base_domain(legitimate):
            heuristic_score += 50
            heuristic_reasons.append(f"Domen imitira '{brand}' — legitimni domen je {legitimate}")
            break

    # Previše subdomaina
    if domain.count('.') > 2:
        heuristic_score += 20
        heuristic_reasons.append(f"Sumnjivo mnogo subdomaina u email domenu: {domain}")

    # Primeni cap i dodaj na ukupni skor
    capped = min(heuristic_score, heuristic_cap)
    if capped > 0:
        score += capped
        reasons.extend(heuristic_reasons)
        if api_says_safe and heuristic_score > heuristic_cap:
            logger.info(
                f"Heuristika za {domain} cappovana: {heuristic_score} → {capped} "
                f"(domen star {age_days} dana, IPQS ok)"
            )

    final_score = min(score, 100)
    logger.info(f"Reputacija {sender}: {final_score}/100 — {reasons}")
    return final_score, reasons