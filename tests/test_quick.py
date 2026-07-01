"""
Brzi test parsera i text analize bez pokretanja servera.
Pokreni: python tests/test_quick.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.utils.email_parser import parse_structured, parse_sender, detect_display_name_spoofing
from app.services.text_analysis import analyze_text


# ─── TEST 1: Parser ───────────────────────────────────────────────────────────
print("=" * 60)
print("TEST 1: Email parser - srpski phishing email")
print("=" * 60)

parsed = parse_structured(
    subject="HITNO: Vaš nalog je blokiran!",
    sender="Raiffeisen Bank <support@raiffeisen-bank-secure.com>",
    reply_to="harvest@evil-domain.ru",
    body_plain="""
    Poštovani korisniče,
    
    Vaš bankovni nalog je privremeno blokiran zbog sumnjive aktivnosti.
    Morate hitno potvrditi vaše podatke u roku od 24 sata kako biste
    sprečili trajno zatvaranje naloga.
    
    Kliknite ovde da biste verifikovali: http://raiffeisen-secure-login.xyz/verify
    
    Unesite: broj kartice, CVV kod i PIN.
    
    Raiffeisen Bank tim
    """,
)

print(f"Sender: {parsed.sender}")
print(f"Sender email: {parsed.sender_email}")
print(f"Sender domain: {parsed.sender_domain}")
print(f"Display name spoofing: {parsed.display_name_spoofing}")
print(f"Reply-To mismatch: {parsed.reply_to_mismatch}")
print(f"Typosquatting target: {parsed.typosquatting_target}")
print(f"URLs found: {parsed.urls}")
print()

# ─── TEST 2: Text Analysis ────────────────────────────────────────────────────
print("=" * 60)
print("TEST 2: Text analysis - srpski phishing keywords")
print("=" * 60)

result = analyze_text(
    subject=parsed.subject,
    body_plain=parsed.body_plain,
)

print(f"Language: {result.detected_language}")
print(f"Score: {result.score}/100")
print(f"Urgency score: {result.urgency_score}")
print(f"Matched keywords ({len(result.matched_keywords)}):")
for kw in result.matched_keywords:
    print(f"  ✓ {kw}")
print()

# ─── TEST 3: Legitimni email ──────────────────────────────────────────────────
print("=" * 60)
print("TEST 3: Legitimni email - ne treba da digne alarm")
print("=" * 60)

legit_result = analyze_text(
    subject="Potvrda vaše narudžbine #12345",
    body_plain="""
    Hvala vam na kupovini! Vaša narudžbina je primljena i biće isporučena
    u roku od 3-5 radnih dana. Za sva pitanja kontaktirajte nas.
    """,
)

print(f"Score: {legit_result.score}/100 (očekivano: nizak)")
print(f"Keywords: {legit_result.matched_keywords}")
print()

# ─── TEST 4: Display name spoofing ───────────────────────────────────────────
print("=" * 60)
print("TEST 4: Display name spoofing detekcija")
print("=" * 60)

cases = [
    ("paypal@paypal.com <phisher@evil.com>", True),
    ("support@microsoft.com <support@microsoft.com>", False),
    ("Dragan Petrović <d.petrovic@company.rs>", False),
    ("security@bank.com <noreply@totally-different.ru>", True),
]

for sender_str, expected in cases:
    result_val = detect_display_name_spoofing(sender_str)
    status = "✓" if result_val == expected else "✗"
    print(f"  {status} '{sender_str[:50]}...' -> spoofing={result_val} (očekivano: {expected})")

print()
print("Svi testovi završeni!")
