"""
URL Analysis Service
--------------------
Proverava URL-ove koristeći:
1. VirusTotal API
2. Google Safe Browsing API
3. Poboljšane lokalne heuristike sa realnim skorovanjem
"""

import re
import os
import asyncio
import logging
from urllib.parse import urlparse

import httpx

from app.models.email_models import UrlAnalysisResult

logger = logging.getLogger(__name__)

VIRUSTOTAL_API = "https://www.virustotal.com/api/v3"
GOOGLE_SAFE_BROWSING_API = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

# ─── LISTE ───────────────────────────────────────────────────────────────────

# Visoko rizični TLD-ovi — često korišćeni za phishing
HIGH_RISK_TLDS = {
    '.ru', '.cn', '.tk', '.ml', '.ga', '.cf', '.gq',  # Besplatni/zloupotrebljeni
    '.xyz', '.top', '.club', '.work', '.date', '.download',
    '.stream', '.gdn', '.racing', '.win', '.accountant',
}

# Srednje rizični TLD-ovi
MEDIUM_RISK_TLDS = {
    '.pw', '.cc', '.su', '.ws', '.info', '.biz',
}

# Legitimni srpski/regionalni TLD-ovi
SAFE_TLDS = {
    '.rs', '.hr', '.ba', '.me', '.si', '.com', '.org',
    '.net', '.edu', '.gov', '.io', '.co',
}

# Brendovi koji se najčešće lažiraju (phishing targets)
IMPERSONATION_TARGETS = {
    'raiffeisen': 'raiffeisenbank.rs',
    'unicredit': 'unicreditbank.rs',
    'kombank': 'kombank.com',
    'intesa': 'intesasanpaolo.rs',
    'paypal': 'paypal.com',
    'microsoft': 'microsoft.com',
    'google': 'google.com',
    'apple': 'apple.com',
    'amazon': 'amazon.com',
    'netflix': 'netflix.com',
    'facebook': 'facebook.com',
    'instagram': 'instagram.com',
    'posta': 'posta.rs',
    'telekom': 'telekom.rs',
    'mts': 'mts.rs',
    'a1': 'a1.rs',
    'din': 'nbs.rs',
    'porezi': 'purs.gov.rs',
    'carina': 'upravacarina.rs',
    'dhl': 'dhl.com',
    'fedex': 'fedex.com',
    'ups': 'ups.com',
}

# Sumnjive reči u URL putanji — phishing indicators
SUSPICIOUS_PATH_KEYWORDS = [
    'verify', 'validate', 'confirm', 'secure', 'login', 'signin',
    'account', 'update', 'suspend', 'unlock', 'restore', 'recover',
    'password', 'credential', 'banking', 'invoice', 'payment',
    'potvrdi', 'verifikuj', 'nalog', 'lozinka', 'placanje',
]

# Free hosting i URL shortener servisi
SUSPICIOUS_FREE_HOSTS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
    'buff.ly', 'rebrand.ly', 'shorturl.at', 'cutt.ly',
    '000webhostapp.com', 'weebly.com', 'wixsite.com', 'wordpress.com',
    'blogspot.com', 'sites.google.com',
    'ngrok.io', 'ngrok.app', 'localhost.run',
}

# Pouzdani domeni — ne penalizovati
TRUSTED_DOMAINS = {
    # Tech
    'microsoft.com', 'google.com', 'apple.com', 'amazon.com',
    'meta.com', 'facebook.com', 'github.com', 'stackoverflow.com',
    # Finance
    'paypal.com', 'raiffeisenbank.rs', 'unicreditbank.rs',
    'kombank.com', 'intesasanpaolo.rs', 'nbs.rs',
    # Srpski servisi
    'posta.rs', 'gov.rs', 'mts.rs', 'telekom.rs', 'a1.rs',
    'kupindo.com', 'kp.rs', 'halo.rs', 'oglasi.rs',
    # Newsletteri
    'morningbrew.com', 'nytimes.com', 'wsj.com', 'substack.com',
    # CDN
    'cloudfront.net', 'fastly.net', 'akamaized.net', 'azureedge.net',
    'googleusercontent.com', 'gstatic.com', 'googleapis.com',
    'cdn.sanity.io', 'cloudfront.net', 'amazonaws.com',
    'cloudflare.com', 'fastly.net', 'akamaized.net',
    'googleapis.com', 'gstatic.com',
}

# Mail infrastructure servisi — pojavljuju se u headerima legitimnih emailova
MAIL_INFRASTRUCTURE_WHITELIST = {
    'mailscanner.info',
    'spamassassin.apache.org',
    'spamhaus.org',
    'barracudacentral.org',
    'sorbs.net',
    'mxtoolbox.com',
    'returnpath.com',
    'validity.com',
    'abusix.com',
    'spamcop.net',
    'uribl.com',
    'surbl.org',
}

# CDN i tracking subdomain paterni
TRUSTED_CDN_PATTERNS = [
    r'cdn-cgi',
    r'cloudfront\.net$',
    r'fastly\.net$',
    r'akamai(zed)?\.net$',
    r'googleusercontent\.com$',
    r'azureedge\.net$',
    r'^(cdn|static|images?|img|media|assets)\.',
]


# ─── MAIN FUNCTION ────────────────────────────────────────────────────────────

async def analyze_urls(urls: list[str]) -> UrlAnalysisResult:
    if not urls:
        return UrlAnalysisResult()

    logger.info(f"🔗 URL analiza za: {urls}")

    result = UrlAnalysisResult(urls_found=urls)
    
    # ── TIER 1: Google Safe Browsing — ako kaže malicious, to je final ────────
    gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    gsb_malicious = set()
    if gsb_key:
        confirmed = await _check_google_safe_browsing(urls, gsb_key)
        gsb_malicious = set(confirmed)
        for url in confirmed:
            result.malicious_urls.append(url)

    # ── TIER 2: VirusTotal ────────────────────────────────────────────────────
    vt_key = os.getenv("VIRUSTOTAL_API_KEY")
    vt_scores = {}
    if vt_key:
        vt_results = await _check_virustotal_batch(urls, vt_key)
        for url, detections in vt_results.items():
            vt_scores[url] = detections
            if detections >= 3:  # 3+ engine-a flagovalo = malicious
                if url not in result.malicious_urls:
                    result.malicious_urls.append(url)
                gsb_malicious.add(url)
            elif detections >= 1:
                result.suspicious_urls.append(url)

    # ── TIER 3: Heuristike — samo za URL-ove koje API nije proverio/čistio ────
    api_available = bool(gsb_key or vt_key)
    
    for url in urls:
        if url in gsb_malicious:
            continue  # API već presudio — ne diraj

        url_score, flags, is_critical = _heuristic_check(url)
        logger.info(f"  → {url[:60]}: score={url_score}, critical={is_critical}, flags={flags}")  # ← DODAJ

        if url_score == 0:
            continue

        # Ako imamo API i URL je prošao clean — drastično smanji težinu heuristike
        if api_available:
            url_in_vt = url in vt_scores
            if url_in_vt and vt_scores[url] == 0:
                # VT kaže čist — heuristika može dodati max 15 poena
                url_score = min(url_score, 15)
            elif url_in_vt:
                # VT kaže sumnjiv — heuristika može dodati max 30 poena
                url_score = min(url_score, 30)
            else:
                # VT nije proverio — heuristika ide do 50
                url_score = min(url_score, 50)

        if is_critical or url_score >= 70:
            if url not in result.malicious_urls:
                result.malicious_urls.append(url)
        elif url_score >= 25:
            if url not in result.suspicious_urls and url not in result.malicious_urls:
                result.suspicious_urls.append(url)

    # ── Finalni skor ──────────────────────────────────────────────────────────
    if result.malicious_urls:
        # Skor baziran na broju malicious URL-ova + VT detections
        max_detections = max((vt_scores.get(u, 0) for u in result.malicious_urls), default=0)
        if gsb_key and any(u in gsb_malicious for u in result.malicious_urls):
            result.score = 95  # GSB confirmed = gotovo sigurno malicious
        elif max_detections >= 5:
            result.score = 90
        elif max_detections >= 3:
            result.score = 80
        else:
            result.score = 65  # Samo heuristika flagovala
    elif result.suspicious_urls:
        result.score = min(30 + len(result.suspicious_urls) * 10, 55)
    else:
        result.score = 0

    result.malicious_urls = list(set(result.malicious_urls))
    result.suspicious_urls = [u for u in set(result.suspicious_urls)
                               if u not in result.malicious_urls]
    return result


# ─── HEURISTIKE ──────────────────────────────────────────────────────────────

def _heuristic_check(url: str) -> tuple[int, list[str], bool]:
    """
    Analizira jedan URL.
    Vraća: (score 0-100, lista flagova, is_critical)
    is_critical = True ako je očigledno maliciozan
    """
    flags = []
    score = 0
    is_critical = False

    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
        full_url = url.lower()

        if not hostname:
            return 0, [], False

        # ── WHITELIST ─────────────────────────────────────────────────────────
        base_domain = _get_base_domain(hostname)

        if base_domain in TRUSTED_DOMAINS:
            return 0, [], False

        for cdn_pattern in TRUSTED_CDN_PATTERNS:
            if re.search(cdn_pattern, hostname):
                return 0, [], False

        if base_domain in MAIL_INFRASTRUCTURE_WHITELIST or hostname in MAIL_INFRASTRUCTURE_WHITELIST:
            return 0, [], False

        # ── KRITIČNI FLAGOVI (instant high score) ─────────────────────────────

        # 1. Subdomain napad: legitimni-brend.com.evil-domen.ru
        #    Pravi domen je ono posle poslednje tačke pre TLD-a
        for brand, legitimate_domain in IMPERSONATION_TARGETS.items():
            if brand in hostname:
                legit_base = _get_base_domain(legitimate_domain)
                # Ako hostname sadrži brend ali nije legitimni domen
                if base_domain != legit_base and base_domain != legitimate_domain:
                    flags.append(f"KRITIČNO: lažira '{brand}' — pravi domen je {legitimate_domain}")
                    score += 80
                    is_critical = True
                    break

        # 2. IP adresa umesto domena
        if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', hostname):
            flags.append("IP adresa umesto domena")
            score += 70
            is_critical = True

        # 3. @ simbol u URL-u
        if '@' in url:
            flags.append("@ simbol — skriva pravi domen")
            score += 65
            is_critical = True

        # ── VISOKO RIZIČNI TLD ────────────────────────────────────────────────
        tld = '.' + hostname.split('.')[-1] if '.' in hostname else ''
        if tld in HIGH_RISK_TLDS:
            flags.append(f"Visoko rizični TLD: {tld}")
            score += 35

        elif tld in MEDIUM_RISK_TLDS:
            flags.append(f"Sumnjivi TLD: {tld}")
            score += 20

        # ── SUMNJIVI SUBDOMENI ────────────────────────────────────────────────

        # Previše tačaka = verovatno subdomain napad
        dot_count = hostname.count('.')
        if dot_count >= 4:
            flags.append(f"Previše subdomaina ({dot_count} tačke) — verovatno napad")
            score += 40
        elif dot_count == 3:
            flags.append(f"Sumnjivo mnogo subdomaina ({dot_count} tačke)")
            score += 20

        # ── SUMNJIVE REČI U PUTANJI ───────────────────────────────────────────
        path_hits = [kw for kw in SUSPICIOUS_PATH_KEYWORDS if kw in path]
        if len(path_hits) >= 2:
            flags.append(f"Sumnjive reči u URL-u: {', '.join(path_hits[:3])}")
            score += 25
        elif len(path_hits) == 1:
            flags.append(f"Sumnjiva reč u URL-u: {path_hits[0]}")
            score += 10

        # ── FREE HOSTING / URL SHORTENER ─────────────────────────────────────
        for suspicious_host in SUSPICIOUS_FREE_HOSTS:
            if hostname == suspicious_host or hostname.endswith(f'.{suspicious_host}'):
                flags.append(f"Sumnjivi hosting servis: {suspicious_host}")
                score += 30
                break

        # ── HTTP ZA FINANSIJSKE SAJTOVE ───────────────────────────────────────
        if parsed.scheme == 'http':
            finance_keywords = ['bank', 'pay', 'account', 'secure', 'login',
                                'banka', 'racun', 'placanje']
            if any(kw in full_url for kw in finance_keywords):
                flags.append("HTTP (ne HTTPS) za finansijski sajt")
                score += 30

        # ── IZUZETNO DUG URL ─────────────────────────────────────────────────
        if len(url) > 200:
            flags.append(f"Sumnjivo dugačak URL ({len(url)} karaktera)")
            score += 15

        # ── RANDOM SUBDOMENI (hex stringovi) ─────────────────────────────────
        # phishing sajtovi često imaju: a3f9b2.evil.com
        subdomain_parts = hostname.split('.')[:-2]
        for part in subdomain_parts:
            if len(part) >= 8 and re.match(r'^[a-f0-9]+$', part):
                flags.append(f"Sumnjivi hex subdomen: {part}")
                score += 20
                break

    except Exception as e:
        logger.warning(f"Greška u heuristic_check za {url}: {e}")

    return min(score, 100), flags, is_critical


def _get_base_domain(hostname: str) -> str:
    """Vraća base domain (npr. 'evil.ru' iz 'sub.evil.ru')."""
    parts = hostname.split('.')
    if len(parts) >= 2:
        return '.'.join(parts[-2:])
    return hostname


# ─── VIRUSTOTAL ───────────────────────────────────────────────────────────────

async def _check_virustotal_batch(urls: list[str], api_key: str) -> dict[str, int]:
    """Proverava URL-ove na VirusTotal."""
    results = {}
    async with httpx.AsyncClient(timeout=10.0) as client:
        for url in urls[:5]:
            try:
                import base64
                url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
                response = await client.get(
                    f"{VIRUSTOTAL_API}/urls/{url_id}",
                    headers={"x-apikey": api_key}
                )
                if response.status_code == 200:
                    data = response.json()
                    stats = data.get("data", {}).get("attributes", {}).get(
                        "last_analysis_stats", {}
                    )
                    results[url] = stats.get("malicious", 0) + stats.get("suspicious", 0)
                else:
                    results[url] = 0
            except Exception as e:
                logger.warning(f"VT greška za {url}: {e}")
                results[url] = 0
            await asyncio.sleep(0.25)
    return results


# ─── GOOGLE SAFE BROWSING ─────────────────────────────────────────────────────

async def _check_google_safe_browsing(urls: list[str], api_key: str) -> list[str]:
    """Proverava URL-ove na Google Safe Browsing."""
    payload = {
        "client": {"clientId": "phishguard", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url} for url in urls],
        }
    }
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{GOOGLE_SAFE_BROWSING_API}?key={api_key}", json=payload
            )
            if response.status_code == 200:
                data = response.json()
                return [m["threat"]["url"] for m in data.get("matches", [])]
    except Exception as e:
        logger.warning(f"GSB greška: {e}")
    return []