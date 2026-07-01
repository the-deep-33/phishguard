"""
PhishGuard — Standalone Demo
=============================
Radi bez ikakvih pip install-a. Samo Python 3.x

Pokreni: python demo.py
"""

import re
import sys
import json
import email
import hashlib
import textwrap
from pathlib import Path
from urllib.parse import urlparse

# ═══════════════════════════════════════════════════════════════════
#  BOJE U TERMINALU
# ═══════════════════════════════════════════════════════════════════
class C:
    RED    = '\033[91m'
    YELLOW = '\033[93m'
    GREEN  = '\033[92m'
    BLUE   = '\033[94m'
    BOLD   = '\033[1m'
    DIM    = '\033[2m'
    RESET  = '\033[0m'

def red(s):    return f"{C.RED}{s}{C.RESET}"
def yellow(s): return f"{C.YELLOW}{s}{C.RESET}"
def green(s):  return f"{C.GREEN}{s}{C.RESET}"
def blue(s):   return f"{C.BLUE}{s}{C.RESET}"
def bold(s):   return f"{C.BOLD}{s}{C.RESET}"
def dim(s):    return f"{C.DIM}{s}{C.RESET}"

def banner(title, color=C.BLUE):
    line = "─" * 60
    print(f"\n{color}{line}")
    print(f"  {C.BOLD}{title}{C.RESET}{color}")
    print(f"{line}{C.RESET}")

def section(title):
    print(f"\n  {C.BOLD}{title}{C.RESET}")
    print(f"  {'·' * 40}")

# ═══════════════════════════════════════════════════════════════════
#  MINI EMAIL PARSER (stdlib only)
# ═══════════════════════════════════════════════════════════════════

URL_REGEX = re.compile(r'https?://[^\s<>"\')\]]+', re.IGNORECASE)

def parse_sender(s):
    if not s: return ('', '')
    m = re.match(r'^(.*?)\s*<([^>]+)>$', s.strip())
    if m: return (m.group(1).strip('"').strip(), m.group(2).strip())
    if '@' in s: return ('', s.strip())
    return ('', '')

def extract_domain(email_addr):
    if '@' in email_addr:
        return email_addr.split('@')[-1].lower().strip('>')
    return None

def levenshtein(a, b):
    if len(a) < len(b): return levenshtein(b, a)
    if not b: return len(a)
    prev = list(range(len(b) + 1))
    for ca in a:
        curr = [prev[0] + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j+1]+1, curr[j]+1, prev[j]+(ca!=cb)))
        prev = curr
    return prev[-1]

TRUSTED = ["raiffeisenbank.rs", "unicreditbank.rs", "kombank.com",
           "paypal.com", "microsoft.com", "google.com", "apple.com",
           "mts.rs", "telekom.rs", "posta.rs", "gov.rs"]

LEET = str.maketrans('013456789', 'oieassitg')

# Česti sufiksi koje napadači dodaju uz brand: "paypal-secure", "microsoft-login"...
PHISHING_SUFFIXES = ['-secure', '-security', '-login', '-verify', '-account',
                     '-bank', '-online', '-web', '-portal', '-support',
                     '-alert', '-update', '-service']

def typosquatting_check(domain):
    base = domain.split('.')[0].lower()
    # Ukloni phishing sufikse
    for suffix in PHISHING_SUFFIXES:
        if base.endswith(suffix):
            base = base[:-len(suffix)]
            break
    base_norm = base.translate(LEET)
    for trusted in TRUSTED:
        tb = trusted.split('.')[0].lower()
        dist = min(levenshtein(base, tb), levenshtein(base_norm, tb))
        if 0 < dist <= 2:
            return trusted
        # Exact match posle normalizacije (micros0ft → microsoft)
        if base_norm == tb and base != tb:
            return trusted
    return None

def parse_email_data(subject, sender, reply_to, body, headers=None):
    display_name, sender_email = parse_sender(sender)
    sender_domain = extract_domain(sender_email) or ""
    _, reply_email = parse_sender(reply_to or "")
    reply_domain = extract_domain(reply_email) or ""

    # Display name spoofing
    spoofing = False
    if re.search(r'[\w.+-]+@[\w.-]+\.\w+', display_name):
        dn_domain = extract_domain(display_name)
        if dn_domain and dn_domain != sender_domain:
            spoofing = True

    urls = list(set(URL_REGEX.findall(body)))
    urls = [re.sub(r'[.,;!?)\]>]+$', '', u) for u in urls]

    return {
        "subject": subject,
        "sender": sender,
        "sender_email": sender_email,
        "sender_domain": sender_domain,
        "display_name": display_name,
        "reply_to_email": reply_email,
        "reply_to_mismatch": bool(reply_domain and sender_domain and reply_domain != sender_domain),
        "display_name_spoofing": spoofing,
        "typosquatting_target": typosquatting_check(sender_domain),
        "body": body,
        "urls": urls,
        "headers": headers or {},
    }

# ═══════════════════════════════════════════════════════════════════
#  HEADER ANALIZA
# ═══════════════════════════════════════════════════════════════════

def analyze_headers(parsed):
    score = 0
    findings = []
    h = " ".join(parsed["headers"].values()).lower()

    # SPF/DKIM/DMARC
    spf  = True if "spf=pass" in h else (False if any(x in h for x in ["spf=fail","spf=none","spf=softfail"]) else None)
    dkim = True if "dkim=pass" in h else (False if "dkim=fail" in h else None)
    dmarc= True if "dmarc=pass" in h else (False if "dmarc=fail" in h else None)

    if spf is False:   score+=25; findings.append("❌ SPF fail — domen nije autorizovan za slanje")
    if dkim is False:  score+=20; findings.append("❌ DKIM fail — potpis nije validan")
    if dmarc is False: score+=15; findings.append("❌ DMARC fail")
    if spf:            findings.append("✅ SPF pass")
    if dkim:           findings.append("✅ DKIM pass")

    if parsed["reply_to_mismatch"]:
        score += 20
        findings.append(f"⚠️  Reply-To domen ({parsed['reply_to_email']}) ≠ sender domen")

    if parsed["display_name_spoofing"]:
        score += 25
        findings.append(f"🎭 Display name spoofing: '{parsed['display_name']}' ≠ '{parsed['sender_email']}'")

    if parsed["typosquatting_target"]:
        score += 30
        findings.append(f"🔤 Typosquatting: '{parsed['sender_domain']}' ≈ '{parsed['typosquatting_target']}'")

    return {"score": min(score, 100), "findings": findings, "spf": spf, "dkim": dkim}

# ═══════════════════════════════════════════════════════════════════
#  TEXT ANALIZA — srpski/hr/bs patterns
# ═══════════════════════════════════════════════════════════════════

PATTERNS = [
    # (regex, label, weight)
    (r"\bhitno\b",                              "urgentnost: hitno",              15),
    (r"\bneodložno\b",                          "urgentnost: neodložno",          15),
    (r"\bžurno\b",                              "urgentnost: žurno",              12),
    (r"\b(24|48|72)\s*sata?\b",                "urgentnost: sat-rok",            20),
    (r"\bu roku od \d+",                        "urgentnost: vremenski rok",      15),
    (r"\bističe\b|\bistječe\b",                 "urgentnost: ističe",             15),
    (r"\bnalog\s*(je\s*)?(blokiran|suspendovan|zaključan)", "nalog: blokiran",   35),
    (r"\bpotvrdite\s+(vaš|vašu|vaše|svoj)\s+nalog", "nalog: potvrda",           35),
    (r"\bverifi(kujte|kacija)\b",              "nalog: verifikacija",            25),
    (r"\bneovlašćen[ae]?\s+transakcij[ae]\b",  "finansije: neovl. transakcija",  40),
    (r"\bneovlaštena?\s+transakcij[ae]\b",     "finansije: neovl. transakcija",  40),
    (r"\bračun\s*(je\s*)?(blokiran|zamrznut)\b","finansije: račun blokiran",     35),
    (r"\bcvv\b",                               "finansije: CVV tražen",          30),
    (r"\bpin\s*kod\b",                         "finansije: PIN tražen",          20),
    (r"\bzaštitn[ie]\s+kod\b",                "finansije: zaštitni kod",        25),
    (r"\bbanka\s*(vas\s*)?obaveštava\b",       "banka: lažno obaveštenje",       30),
    (r"\bbanka\s*(vas\s*)?obavještava\b",      "banka: lažno obaveštenje",       30),
    (r"\bdobitn[ik]\s+ste\b",                 "nagrada: dobitnik ste",          35),
    (r"\bslučajno\s+odabran\b",               "nagrada: slučajno odabran",      40),
    (r"\bkliknite?\s+(ovde|ovdje|na\s+link)\b","akcija: klikni ovde",           20),
    (r"\bJMBG\b",                              "podaci: JMBG tražen",            35),
    (r"\bbroj\s+lične\s+karte\b",             "podaci: broj LK tražen",         40),
    (r"\bpaket\s+(čeka|zadržan)\b",           "dostava: paket zadržan",         25),
    (r"\bcarinsk[ae]\s+taksa\b",              "dostava: carinska taksa",        30),
]

COMPILED = [(re.compile(p, re.IGNORECASE|re.UNICODE), l, w) for p,l,w in PATTERNS]

def analyze_text(subject, body):
    text = f"{subject} {body}"
    matched = []
    score = 0
    for regex, label, weight in COMPILED:
        if regex.search(text):
            matched.append((label, weight))
            score += weight

    # Capslock bonus
    letters = [c for c in text if c.isalpha()]
    caps_ratio = sum(1 for c in letters if c.isupper()) / max(len(letters), 1)
    if caps_ratio > 0.3:
        score += 15
        matched.append(("tekst: previše velikih slova", 15))

    # Jezik
    lang = "sr" if re.search(r'[а-яА-Я]', text) else (
        "sr" if re.search(r'\b(nalog|hitno|banka|kliknite|vaš)\b', text, re.I) else "en"
    )

    return {
        "score": min(score, 100),
        "matched": matched,
        "language": lang,
    }

# ═══════════════════════════════════════════════════════════════════
#  URL HEURISTIKE (bez API-ja)
# ═══════════════════════════════════════════════════════════════════

FREE_HOSTS = ['bit.ly', 'tinyurl.com', '000webhostapp.com', 'ngrok.io', 'ngrok.app']
BANK_KW    = ['bank', 'secure', 'login', 'verify', 'account', 'paypal',
              'raiffeisen', 'unicredit', 'microsoft', 'google', 'apple']

def analyze_urls(urls):
    findings = []
    score = 0
    for url in urls:
        try:
            p = urlparse(url)
            h = (p.hostname or "").lower()
            url_flags = []

            if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', h):
                url_flags.append("IP adresa umesto domena")
            if h.count('.') > 3:
                url_flags.append("previše subdomaina")
            if '@' in url:
                url_flags.append("@ trik za skrivanje pravog domena")
            if p.scheme == 'http' and any(k in h for k in BANK_KW):
                url_flags.append("HTTP (ne HTTPS) za finansijski sajt")
            if any(h == fh or h.endswith('.'+fh) for fh in FREE_HOSTS):
                url_flags.append("sumnjiv servis (free hosting / URL shortener)")
            if any(k in h for k in BANK_KW) and not any(h.endswith(f'{k}.com') or h.endswith(f'{k}.rs') for k in BANK_KW):
                url_flags.append(f"lažni bankarski/servisni domen")
            if len(url) > 150:
                url_flags.append("izuzetno dugačak URL")

            if url_flags:
                findings.append((url, url_flags))
                score += 20 * len(url_flags)
        except:
            pass
    return {"score": min(score, 100), "findings": findings}

# ═══════════════════════════════════════════════════════════════════
#  AGREGATOR (bez LLM-a — rule-based fallback)
# ═══════════════════════════════════════════════════════════════════

def aggregate(header, text, url_r):
    score = int(
        header["score"] * 0.30 +
        text["score"]   * 0.35 +  # Text dobija više težine — najrelevantniji signal
        url_r["score"]  * 0.35
    )
    # Ako je text analiza jako visoka — minimum je SUMNJIV
    if text["score"] >= 60:
        score = max(score, 40)
    # Ako su URL ili header kritično visoki — minimum je OPASAN
    if url_r["score"] >= 80 or header["score"] >= 80:
        score = max(score, 75)

    if score < 35:   level, icon = "BEZBEDAN",  green("✅ BEZBEDAN")
    elif score < 70: level, icon = "SUMNJIV",   yellow("⚠️  SUMNJIV")
    else:            level, icon = "OPASAN",    red("🚨 OPASAN")
    return score, level, icon

def generate_explanation_sr(level, score, header, text, url_r, subject, sender):
    reasons = []
    if header["findings"]:
        for f in header["findings"]:
            if f.startswith(("❌","⚠️","🎭","🔤")):
                reasons.append(f)
    if text["matched"]:
        top = sorted(text["matched"], key=lambda x: x[1], reverse=True)[:3]
        reasons.append("Detektovane phishing fraze: " + ", ".join(l for l,_ in top))
    if url_r["findings"]:
        reasons.append(f"Sumnjivi URL-ovi: {len(url_r['findings'])} detektovan(o)")

    if level == "OPASAN":
        expl = (
            f"Ova poruka je veoma opasna (skor: {score}/100). "
            f"Pošiljalac '{sender}' pokazuje jasne znakove phishing napada. "
            + (f"Uočeni problemi: {'; '.join(reasons[:2])}." if reasons else "")
        )
        advice = (
            "⛔ Ne klikajte ni na jedan link i ne otvarajte priložene fajlove. "
            "Ne unosite lozinku, broj kartice ni bilo koje lične podatke. "
            "Prijavite poruku kao phishing i odmah je obrišite."
        )
    elif level == "SUMNJIV":
        expl = (
            f"Ova poruka je sumnjiva (skor: {score}/100) i zahteva opreznost. "
            + (f"Razlozi sumnje: {'; '.join(reasons[:2])}." if reasons else "")
        )
        advice = (
            "⚠️  Pre nego što kliknete na bilo šta, kontaktirajte pošiljaoca "
            "direktno putem zvaničnog broja telefona ili sajta. "
            "Ne koristite kontakt podatke iz ove poruke."
        )
    else:
        expl = f"Ova poruka izgleda legitimno (skor: {score}/100). Nismo detektovali jasne znakove phishinga."
        advice = "✅ Možete nastaviti normalno, ali uvek budite oprezni kod klikanja na linkove."

    return expl, advice

# ═══════════════════════════════════════════════════════════════════
#  PRINT REZULTATA
# ═══════════════════════════════════════════════════════════════════

def print_result(name, parsed, header, text_r, url_r):
    score, level, icon = aggregate(header, text_r, url_r)
    expl, advice = generate_explanation_sr(level, score, header, text_r, url_r,
                                           parsed["subject"], parsed["sender"])

    banner(f"TEST: {name}")

    section("📧 Email info")
    print(f"  Pošiljalac : {parsed['sender']}")
    print(f"  Naslov     : {parsed['subject']}")
    print(f"  Reply-To   : {parsed['reply_to_email'] or '(nema)'}")
    if parsed["urls"]:
        print(f"  URL-ovi    : {', '.join(parsed['urls'][:2])}")

    section("🔍 Header analiza")
    print(f"  Skor: {header['score']}/100")
    for f in header["findings"]:
        print(f"    {f}")

    section("📝 Text analiza")
    print(f"  Skor: {text_r['score']}/100  |  Jezik: {text_r['language']}")
    if text_r["matched"]:
        print(f"  Detektovani patterns ({len(text_r['matched'])}):")
        for label, weight in sorted(text_r["matched"], key=lambda x: x[1], reverse=True)[:6]:
            bar = "█" * (weight // 5)
            print(f"    {dim(bar):15s} +{weight:2d}  {label}")

    section("🔗 URL analiza")
    print(f"  Skor: {url_r['score']}/100  |  URL-ovi: {len(parsed['urls'])}")
    for url, flags in url_r["findings"]:
        short_url = url[:55] + "..." if len(url) > 55 else url
        print(f"    ⚠️  {yellow(short_url)}")
        for flag in flags:
            print(f"       → {flag}")

    section("📊 Finalni rezultat")
    score_bar = "█" * (score // 5) + "░" * (20 - score // 5)
    color = C.RED if score >= 70 else (C.YELLOW if score >= 35 else C.GREEN)
    print(f"  [{color}{score_bar}{C.RESET}] {score}/100")
    print(f"  Status: {icon}")

    section("💬 Objašnjenje (srpski)")
    for line in textwrap.wrap(expl, 56):
        print(f"  {line}")

    section("✋ Savet korisniku")
    for line in textwrap.wrap(advice, 56):
        print(f"  {line}")

    print()
    return score

# ═══════════════════════════════════════════════════════════════════
#  TEST SLUČAJEVI
# ═══════════════════════════════════════════════════════════════════

TEST_CASES = [
    {
        "name": "Klasični bankarski phishing (srpski)",
        "subject": "HITNO: Vaš nalog je blokiran!",
        "sender": "Raiffeisen Bank <support@raiffeisen-secure.xyz>",
        "reply_to": "harvest@evil-collector.ru",
        "body": """
            Poštovani korisniče,

            Vaš bankovski nalog je privremeno blokiran zbog sumnjive aktivnosti.
            Morate hitno potvrditi vaše podatke u roku od 24 sata kako biste
            sprečili trajno zatvaranje naloga.

            Kliknite ovde da biste verifikovali nalog:
            http://raiffeisen-secure.xyz/login?token=abc123

            Biće vam potrebni: broj kartice, CVV kod i PIN kod.

            Raiffeisen Bank tim
        """,
        "headers": {"authentication-results": "spf=fail dkim=fail dmarc=fail"},
    },
    {
        "name": "Nagrada / lottery phishing",
        "subject": "Čestitamo! Dobitnik ste nagrade!",
        "sender": "MTS Nagradna Igra <nagrada@mts-rewards-official.com>",
        "reply_to": "",
        "body": """
            Poštovani,

            Slučajno ste odabrani kao dobitnik nagrade — iPhone 15 Pro!
            
            Da biste preuzeli nagradu, potrebno je da potvrdite vaše lične podatke
            i broj lične karte u roku od 48 sati.

            Kliknite ovde: https://bit.ly/mts-nagrada-2024
            
            MTS tim
        """,
        "headers": {},
    },
    {
        "name": "Legitimni email (potvrda narudžbine)",
        "subject": "Potvrda vaše narudžbine #SR-2024-78542",
        "sender": "Kupindo <noreply@kupindo.com>",
        "reply_to": "",
        "body": """
            Hvala vam na kupovini!

            Vaša narudžbina #SR-2024-78542 je uspešno primljena i prosleđena prodavcu.
            Očekivano vreme isporuke: 3-5 radnih dana.

            Za sva pitanja kontaktirajte nas putem Kupindo poruka ili na support@kupindo.com

            Kupindo tim
        """,
        "headers": {"authentication-results": "spf=pass dkim=pass dmarc=pass"},
    },
    {
        "name": "Typosquatting — Microsoft phishing",
        "subject": "Your account needs immediate attention",
        "sender": "Microsoft Security <alert@micros0ft-security.com>",
        "reply_to": "no-reply@accounts-microsoft.xyz",
        "body": """
            Vaš Microsoft nalog zahteva hitnu verifikaciju.
            
            Detektovana je sumnjiva aktivnost. Vaš pristup je onemogućen.
            Kliknite na link za verifikaciju:
            https://micros0ft-security.com/verify?id=12345&redirect=steal
            
            Ako ne reagujete u roku od 24 sata, nalog će biti trajno zaključan.
        """,
        "headers": {"authentication-results": "spf=fail"},
    },
]

# ═══════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print(f"""
{C.BOLD}{C.BLUE}
  ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗
  ██╔══██╗██║  ██║██║██╔════╝██║  ██║
  ██████╔╝███████║██║███████╗███████║
  ██╔═══╝ ██╔══██║██║╚════██║██╔══██║
  ██║     ██║  ██║██║███████║██║  ██║
  ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝
  GUARD — Phishing detekcija za lokalne jezike
{C.RESET}""")

    scores = []
    for tc in TEST_CASES:
        parsed = parse_email_data(
            tc["subject"], tc["sender"], tc["reply_to"],
            tc["body"], tc.get("headers", {})
        )
        header = analyze_headers(parsed)
        text_r = analyze_text(tc["subject"], tc["body"])
        url_r  = analyze_urls(parsed["urls"])
        score  = print_result(tc["name"], parsed, header, text_r, url_r)
        scores.append((tc["name"], score))

    # Rezime
    banner("REZIME SVIH TESTOVA", C.BOLD)
    for name, score in scores:
        if score >= 70:
            icon = red(f"🚨 {score:3d}/100  OPASAN")
        elif score >= 35:
            icon = yellow(f"⚠️  {score:3d}/100  SUMNJIV")
        else:
            icon = green(f"✅  {score:3d}/100  BEZBEDAN")
        print(f"  {icon}  — {name}")

    print(f"\n  {dim('Za puni backend: uvicorn app.main:app --reload')}")
    print(f"  {dim('API docs: http://localhost:8000/docs')}\n")
