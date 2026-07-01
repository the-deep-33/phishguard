"""
Text Analysis Service
---------------------
Rule-based detekcija phishinga u tekstu na srpskom, hrvatskom i bosanskom.
Detektuje: keywords, urgentni jezik, sumnjive fraze.

Sentence-transformer similarity se dodaje naknadno kad se instaliraju modeli.
"""

import re
import logging
from dataclasses import dataclass, field

from app.models.email_models import TextAnalysisResult

logger = logging.getLogger(__name__)


# ─── PHISHING KEYWORDS ───────────────────────────────────────────────────────
# Organizovani po kategorijama i težini (weight)

PHISHING_PATTERNS: list[dict] = [

    # URGENTNOST / PRETNJA
    {"pattern": r"\b(hitno)\b", "label": "urgentnost: hitno", "weight": 15},
    {"pattern": r"хитно", "label": "urgentnost: hitno (ćir)", "weight": 15},
    {"pattern": r"\b(neodložno)\b", "label": "urgentnost: neodložno", "weight": 15},
    {"pattern": r"неодложно", "label": "urgentnost: neodložno (ćir)", "weight": 15},
    {"pattern": r"\b(kritičan|kritična|kritično)\b", "label": "urgentnost: kritično stanje", "weight": 25},
    {"pattern": r"критичан|критична|критично", "label": "urgentnost: kritično (ćir)", "weight": 25},
    {"pattern": r"!!!+", "label": "urgentnost: višestruki uzvičnici", "weight": 15},
    {"pattern": r"\b(posljednji|poslednji)\s+\b(rok)\b", "label": "urgentnost: rok", "weight": 15},
    {"pattern": r"последњи\s+рок", "label": "urgentnost: rok (ćir)", "weight": 15},
    {"pattern": r"\b(žurno)\b", "label": "urgentnost: žurno", "weight": 12},
    {"pattern": r"журно", "label": "urgentnost: žurno (ćir)", "weight": 12},
    {"pattern": r"\b(u roku od)\s+\d+", "label": "urgentnost: vremenski rok", "weight": 15},
    {"pattern": r"у року од\s+\d+", "label": "urgentnost: vremenski rok (ćir)", "weight": 15},
    {"pattern": r"\b(24|48|72)\s*(sata|sat)?\b", "label": "urgentnost: sat-rok", "weight": 20},
    {"pattern": r"(24|48|72)\s*(сата|сат)?", "label": "urgentnost: sat-rok (ćir)", "weight": 20},
    {"pattern": r"\b(istječe|ističe)\b", "label": "urgentnost: ističe", "weight": 15},
    {"pattern": r"истиче", "label": "urgentnost: ističe (ćir)", "weight": 15},

    # NALOG / PRISTUP
    {"pattern": r"\b(nalog)\s*(je)?\s*(blokiran|obustavljen|suspendovan|zaključan)\b", "label": "nalog: blokiran", "weight": 35},
    {"pattern": r"налог\s*(је)?\s*(блокиран|обустављен|суспендован|закључан)", "label": "nalog: blokiran (ćir)", "weight": 35},
    {"pattern": r"\b(zatvaranje|zatvoren)\b.*\b(nalog)\b", "label": "nalog: zatvaranje", "weight": 40},
    {"pattern": r"затварање|затворен.*налог|налог.*затвор", "label": "nalog: zatvaranje (ćir)", "weight": 40},
    {"pattern": r"\b(izbeg)\w*\s+(zatvaranje)\b", "label": "urgentnost: izbegni zatvaranje", "weight": 35},
    {"pattern": r"избег\w*\s+затварање", "label": "urgentnost: izbegni zatvaranje (ćir)", "weight": 35},
    {"pattern": r"\b(suspendovan|obustav)\b", "label": "nalog: suspendovan", "weight": 30},
    {"pattern": r"суспендован|обустав", "label": "nalog: suspendovan (ćir)", "weight": 30},
    {"pattern": r"\b(pristup)\s*(je)?\s*(onemogućen|blokiran|ograničen)\b", "label": "pristup: blokiran", "weight": 30},
    {"pattern": r"приступ\s*(је)?\s*(онемогућен|блокиран|ограничен)", "label": "pristup: blokiran (ćir)", "weight": 30},
    {"pattern": r"\b(potvrdite)\s+(vaš|vašu|vaše|svoj)\s+(nalog)\b", "label": "nalog: potvrda", "weight": 35},
    {"pattern": r"потврдите\s+(ваш|вашу|ваше|свој)\s+налог", "label": "nalog: potvrda (ćir)", "weight": 35},
    {"pattern": r"\b(verifikuj|verifikacija)\b", "label": "nalog: verifikacija", "weight": 25},
    {"pattern": r"верификуј|верификација", "label": "nalog: verifikacija (ćir)", "weight": 25},
    {"pattern": r"\b(autentik|autentific)\w*\b", "label": "nalog: autentifikacija", "weight": 20},
    {"pattern": r"аутентик\w*|аутентифик\w*", "label": "nalog: autentifikacija (ćir)", "weight": 20},
    {"pattern": r"\b(lozink)\w*\b.*(promen)\w*\b", "label": "lozinka: promena", "weight": 20},
    {"pattern": r"лозинк\w*.*промен\w*", "label": "lozinka: promena (ćir)", "weight": 20},

    # FINANSIJE
    {"pattern": r"\b(banka)\s*(vas)?\s*(obavještava|obaveštava)\b", "label": "banka: obaveštenje", "weight": 30},
    {"pattern": r"банка\s*(вас)?\s*(обавештава|обавјештава)", "label": "banka: obaveštenje (ćir)", "weight": 30},
    {"pattern": r"\b(neovlaš)\w*\s+(transakcij)\w*\b", "label": "finansije: neovlašćena transakcija", "weight": 40},
    {"pattern": r"неовлаш\w*\s+трансакциј\w*", "label": "finansije: neovlašćena transakcija (ćir)", "weight": 40},
    {"pattern": r"\b(kreditn)\w*\s+(kartic)\w*\b", "label": "finansije: kreditna kartica", "weight": 10},
    {"pattern": r"кредитн\w*\s+картиц\w*", "label": "finansije: kreditna kartica (ćir)", "weight": 10},
    {"pattern": r"\b(račun)\s*(je)?\s*(blokiran|zamrznut)\b", "label": "finansije: račun blokiran", "weight": 35},
    {"pattern": r"рачун\s*(је)?\s*(блокиран|замрзнут)", "label": "finansije: račun blokiran (ćir)", "weight": 35},
    {"pattern": r"\b(zaštitn)\w*\s+(kod)\b", "label": "finansije: zaštitni kod", "weight": 25},
    {"pattern": r"заштитн\w*\s+код", "label": "finansije: zaštitni kod (ćir)", "weight": 25},
    {"pattern": r"\b(pin)\s*(kod)\b", "label": "finansije: PIN", "weight": 20},
    {"pattern": r"пин\s*код", "label": "finansije: PIN (ćir)", "weight": 20},
    {"pattern": r"\bcvv\b", "label": "finansije: CVV", "weight": 30},
    {"pattern": r"цвв", "label": "finansije: CVV (ćir)", "weight": 30},

    # NAGRADE / DOBITCI
    {"pattern": r"\b(čestit)\w*\b.*(dobitn)\w*\b", "label": "nagrada: dobitnik", "weight": 30},
    {"pattern": r"честит\w*.*добитн\w*", "label": "nagrada: dobitnik (ćir)", "weight": 30},
    {"pattern": r"\b(dobitn)\w*\s+(ste)\b", "label": "nagrada: dobitnik ste", "weight": 35},
    {"pattern": r"добитн\w*\s+сте", "label": "nagrada: dobitnik ste (ćir)", "weight": 35},
    {"pattern": r"\b(nagradu)\s+(možete)?\s*(preuzeti)\b", "label": "nagrada: preuzimanje", "weight": 35},
    {"pattern": r"награду\s+(можете)?\s*преузети", "label": "nagrada: preuzimanje (ćir)", "weight": 35},
    {"pattern": r"\b(slučajno)\s+(odabran)\b", "label": "nagrada: slučajno odabran", "weight": 40},
    {"pattern": r"случајно\s+одабран", "label": "nagrada: slučajno odabran (ćir)", "weight": 40},
    {"pattern": r"\b(besplatn)\w*\b.*(iPhone|laptop|automobil|poklon)\b", "label": "nagrada: besplatan poklon", "weight": 40},
    {"pattern": r"бесплатн\w*.*(iPhone|laptop|аутомобил|поклон)", "label": "nagrada: besplatan poklon (ćir)", "weight": 40},

    # LIČNI PODACI
    {"pattern": r"\b(potvrdit)\w*\s+(vaše|lične|osobne)\s+(podatke)\b", "label": "podaci: potvrda", "weight": 35},
    {"pattern": r"потврдит\w*\s+(ваше|личне|особне)\s+податке", "label": "podaci: potvrda (ćir)", "weight": 35},
    {"pattern": r"\b(netačn|neisprav)\w*\s+(podatak)\w*\b", "label": "podaci: netačni", "weight": 30},
    {"pattern": r"нетачн\w*\s+податак\w*|неисправ\w*\s+податак\w*", "label": "podaci: netačni (ćir)", "weight": 30},
    {"pattern": r"\b(unesi)\w*\s+(broj)?\s*(kartice|dokumenta|pasoša)\b", "label": "podaci: unos dokumenta", "weight": 40},
    {"pattern": r"унеси\w*\s+(број)?\s*(картице|документа|пасоша)", "label": "podaci: unos dokumenta (ćir)", "weight": 40},
    {"pattern": r"\bJMBG\b", "label": "podaci: JMBG", "weight": 35},
    {"pattern": r"ЈМБГ", "label": "podaci: JMBG (ćir)", "weight": 35},
    {"pattern": r"\b(broj)\s+(lične)\s+(karte)\b", "label": "podaci: broj lične karte", "weight": 40},
    {"pattern": r"број\s+личне\s+карте", "label": "podaci: broj lične karte (ćir)", "weight": 40},

    # KLIKNI / AKCIJA
    {"pattern": r"\b(klikni)\w*\s+(ovde|ovdje|na\s+link|na\s+dugme)\b", "label": "akcija: klikni ovde", "weight": 20},
    {"pattern": r"кликни\w*\s+(овде|овдје|на\s+линк|на\s+дугме)", "label": "akcija: klikni ovde (ćir)", "weight": 20},
    {"pattern": r"\b(prijavi)\w*\s+(se)\s+(sada)\b", "label": "akcija: prijavi se sada", "weight": 15},
    {"pattern": r"пријави\w*\s+се\s+сада", "label": "akcija: prijavi se sada (ćir)", "weight": 15},
    {"pattern": r"\b(preuzm)\w*\s+(sada|odmah)\b", "label": "akcija: preuzmi sada", "weight": 15},
    {"pattern": r"преузм\w*\s+(сада|одмах)", "label": "akcija: preuzmi sada (ćir)", "weight": 15},

    # DOSTAVA / PAKET
    {"pattern": r"\b(paket)\s+(čeka|zadržan)\b", "label": "dostava: paket zadržan", "weight": 25},
    {"pattern": r"пакет\s+(чека|задржан)", "label": "dostava: paket zadržan (ćir)", "weight": 25},
    {"pattern": r"\b(carinsk)\w*\s+(taksa)\b", "label": "dostava: carinska taksa", "weight": 30},
    {"pattern": r"царинск\w*\s+такса", "label": "dostava: carinska taksa (ćir)", "weight": 30},
    {"pattern": r"\b(pošta)\s+(obavještava|obaveštava)\b", "label": "dostava: pošta obaveštava", "weight": 25},
    {"pattern": r"пошта\s+(обавештава|обавјештава)", "label": "dostava: pošta obaveštava (ćir)", "weight": 25},

    # ADVANCE FEE FRAUD / 419 SCAM
    {"pattern": r"\b(kamatn)\w*\s+(stop)\w*\s+(od)\s+\d", "label": "prevara: kamatna stopa ponuda", "weight": 45},
    {"pattern": r"каматн\w*\s+стоп\w*\s+од\s+\d", "label": "prevara: kamatna stopa ponuda (ćir)", "weight": 45},
    {"pattern": r"\b(kredit)\w*\b.{0,40}\d+\s*%", "label": "prevara: kredit sa procentom", "weight": 40},
    {"pattern": r"кредит\w*.{0,40}\d+\s*%", "label": "prevara: kredit sa procentom (ćir)", "weight": 40},
    {"pattern": r"(lični|poslovn|investicion|projektni)\s+(kredit)", "label": "prevara: vrste kredita", "weight": 35},
    {"pattern": r"(лични|пословн|инвестицион|пројектни)\s+(кредит)", "label": "prevara: vrste kredita (ćir)", "weight": 35},
    {"pattern": r"\b(Ocean\s+Finance|Global\s+Finance|World\s+Finance|International\s+Finance)\b", "label": "prevara: lažna finansijska institucija", "weight": 50},
    {"pattern": r"\b(odobr)\w*\s+(kredit)\b", "label": "prevara: odobrenje kredita", "weight": 40},
    {"pattern": r"одобр\w*\s+кредит", "label": "prevara: odobrenje kredita (ćir)", "weight": 40},
    {"pattern": r"\b(zajm)\b.{0,30}\d+\s*%", "label": "prevara: zajam sa procentom", "weight": 40},
    {"pattern": r"зајм.{0,30}\d+\s*%", "label": "prevara: zajam sa procentom (ćir)", "weight": 40},

    # Traženje ličnih podataka za "prijavu"
    {"pattern": r"\bPuno\s+(ime|Ime)\s*[:\.\*]{1,3}", "label": "podaci: traženje punog imena", "weight": 35},
    {"pattern": r"Пуно\s+[Ии]ме\s*[:\.\*]{1,3}", "label": "podaci: traženje punog imena (ćir)", "weight": 35},
    {"pattern": r"\b(Zemlja)\s*[:\.\*]{1,3}", "label": "podaci: zemlja tražena", "weight": 25},
    {"pattern": r"Земља\s*[:\.\*]{1,3}", "label": "podaci: zemlja tražena (ćir)", "weight": 25},
    {"pattern": r"\b(Iznos)\s+(kredita)\s*[:\.\*]{1,3}", "label": "podaci: iznos kredita tražen", "weight": 40},
    {"pattern": r"Износ\s+кредита\s*[:\.\*]{1,3}", "label": "podaci: iznos kredita tražen (ćir)", "weight": 40},
    {"pattern": r"\b(Trajanje)\s+(kredita)\s*[:\.\*]{1,3}", "label": "podaci: trajanje kredita", "weight": 35},
    {"pattern": r"Трајање\s+кредита\s*[:\.\*]{1,3}", "label": "podaci: trajanje kredita (ćir)", "weight": 35},
    {"pattern": r"\b(Namena|Namjena)\s+(kredita)\s*[:\.\*]{1,3}", "label": "podaci: namena kredita", "weight": 30},
    {"pattern": r"Намена\s+кредита\s*[:\.\*]{1,3}", "label": "podaci: namena kredita (ćir)", "weight": 30},
    {"pattern": r"\bTelefon\s*[:\.\*]{1,3}", "label": "podaci: telefon tražen", "weight": 25},
    {"pattern": r"Телефон\s*[:\.\*]{1,3}", "label": "podaci: telefon tražen (ćir)", "weight": 25},
    {"pattern": r"\b(popunite)\s+(sledeće|obrazac|podatke|formular)\b", "label": "prevara: popunjavanje formulara", "weight": 30},
    {"pattern": r"попуните\s+(следеће|образац|податке|формулар)", "label": "prevara: popunjavanje formulara (ćir)", "weight": 30},

    # Lažni predstavnici
    {"pattern": r"\b(Gospodin|Gospođa)\s+[A-ZŠĐŽČĆ][a-zšđžčćA-ZŠĐŽČĆ]+\s+[A-ZŠĐŽČĆ][a-zšđžčćA-ZŠĐŽČĆ]+\b", "label": "prevara: lažni predstavnik", "weight": 20},
    {"pattern": r"Господин\s+\w+\s+\w+|Господа\s+\w+\s+\w+", "label": "prevara: lažni predstavnik (ćir)", "weight": 20},
    {"pattern": r"\b(agent|zastupnik|menadžer)\s+(za)\s+(kredit|zajam|finansij)\w*\b", "label": "prevara: lažni agent", "weight": 35},
    {"pattern": r"(агент|заступник|менаџер)\s+за\s+(кредит|зајам|финансиј)\w*", "label": "prevara: lažni agent (ćir)", "weight": 35},
    {"pattern": r"\b(čekamo)\s+(vašu)\s+(poštu|poruku|odgovor)\b", "label": "prevara: čekamo odgovor", "weight": 25},
    {"pattern": r"чекамо\s+вашу\s+(пошту|поруку|одговор)", "label": "prevara: čekamo odgovor (ćir)", "weight": 25},

    # MEŠANJE JEZIKA
    {"pattern": r"(Dear\s+(Sir|Madam|Customer|Friend)).{0,100}(poštovan|vaš)", "label": "tekst: mešanje jezika (en/sr)", "weight": 20},
    {"pattern": r"(Dear\s+(Sir|Madam|Customer|Friend)).{0,100}(поштован|ваш)", "label": "tekst: mešanje jezika en/ćir", "weight": 20},
    {"pattern": r"(Poštovani|Поштовани).{0,200}(click here|verify now|login|account suspended)", "label": "tekst: mešanje jezika (sr/en)", "weight": 20},
    {"pattern": r"\b(Regards|Sincerely|Best wishes)\b.{0,50}(banka|pošta|kredit)", "label": "tekst: engleski potpis srpski kontekst", "weight": 15},
    {"pattern": r"\b(Regards|Sincerely|Best wishes)\b.{0,50}(банка|пошта|кредит)", "label": "tekst: engleski potpis ćirilica", "weight": 15},

    # SOCIJALNI INŽENJERING
    {"pattern": r"\b(poverljiv|konfidencijaln|tajn)\w*\b", "label": "manipulacija: poverljivo", "weight": 20},
    {"pattern": r"поверљив\w*|конфиденцијалн\w*|тајн\w*", "label": "manipulacija: poverljivo (ćir)", "weight": 20},
    {"pattern": r"\b(samo\s+(vi)|isključivo\s+(vama)|posebno\s+(odabrani))\b", "label": "manipulacija: ekskluzivnost", "weight": 25},
    {"pattern": r"само\s+ви|искључиво\s+вама|посебно\s+одабрани", "label": "manipulacija: ekskluzivnost (ćir)", "weight": 25},
    {"pattern": r"\b(ne\s+(govorite)|nemojte\s+(reći))\s+(nikome)\b", "label": "manipulacija: tajnost", "weight": 30},
    {"pattern": r"не\s+говорите\s+никоме|немојте\s+рећи\s+никоме", "label": "manipulacija: tajnost (ćir)", "weight": 30},
    {"pattern": r"\b(nasljedstvo|nasledstvo|ostavin)\w*\b", "label": "prevara: nasledstvo", "weight": 40},
    {"pattern": r"наследство\w*|оставин\w*", "label": "prevara: nasledstvo (ćir)", "weight": 40},
    {"pattern": r"\b(milion|billion|milijard)\w*\s+(dolara|evra|funti|USD|EUR|GBP)\b", "label": "prevara: velika suma novca", "weight": 45},
    {"pattern": r"милион\w*\s+(долара|евра|УСД|ЕУР)|милијард\w*\s+(долара|евра)", "label": "prevara: velika suma novca (ćir)", "weight": 45},
    {"pattern": r"\b(prenos)\s+(sredstava|novca|fonda)\b", "label": "prevara: prenos novca", "weight": 40},
    {"pattern": r"пренос\s+(средстава|новца|фонда)", "label": "prevara: prenos novca (ćir)", "weight": 40},
    {"pattern": r"\b(profit|provizija|udeo)\s+od\s+\d+\s*%\b", "label": "prevara: udeo od profita", "weight": 45},
    {"pattern": r"(профит|провизија|удео)\s+од\s+\d+\s*%", "label": "prevara: udeo od profita (ćir)", "weight": 45},

    # LAŽNE INSTITUCIJE
    {"pattern": r"\b(United\s+Nations|UN\s+Agency|World\s+Bank|IMF|Interpol)\b", "label": "prevara: lažna međunarodna organizacija", "weight": 50},
    {"pattern": r"\b(Ministarstvo)\s+(finansija|pravde)\b.{0,100}(nagrada|isplata|kredit)", "label": "prevara: lažno ministarstvo", "weight": 50},
    {"pattern": r"Министарство\s+(финансија|правде).{0,100}(награда|исплата|кредит)", "label": "prevara: lažno ministarstvo (ćir)", "weight": 50},
    {"pattern": r"\b(Narodna\s+banka|Centralna\s+banka|NBS)\b.{0,50}(zahtev|potvrda|isplata)", "label": "prevara: lažna centralna banka", "weight": 45},
    {"pattern": r"Народна\s+банка|НБС.{0,50}(захтев|потврда|исплата)", "label": "prevara: lažna centralna banka (ćir)", "weight": 45},

    # TEHNIČKI PHISHING SIGNALI
    {"pattern": r"\b(IP\s+adresa)\b.{0,30}(detektovan|kompromitovan|prijavljen)", "label": "tech: lažna IP detekcija", "weight": 35},
    {"pattern": r"ИП\s+адреса.{0,30}(детектован|компромитован|пријављен)", "label": "tech: lažna IP detekcija (ćir)", "weight": 35},
    {"pattern": r"\b(uređaj|računar)\b.{0,30}(zaražen|virus|malware|hakovan)", "label": "tech: lažna zaraza uređaja", "weight": 40},
    {"pattern": r"(уређај|рачунар).{0,30}(заражен|вирус|малвер|хакован)", "label": "tech: lažna zaraza uređaja (ćir)", "weight": 40},
    {"pattern": r"\b(Microsoft|Apple|Google)\s+(support|podrška)\b.{0,50}(pozovite|nazovite)", "label": "tech support scam", "weight": 45},
    {"pattern": r"(Мајкрософт|Аpple|Гугл)\s+(подршка|support).{0,50}(позовите|назовите)", "label": "tech support scam (ćir)", "weight": 45},
    {"pattern": r"\b(pozovite|nazovite)\s+(nas)\b.{0,20}\+?\d[\d\s\-\(\)]{7,}", "label": "tech: poziv na sumnjiv telefon", "weight": 30},
    {"pattern": r"(позовите|назовите)\s+нас.{0,20}\+?\d[\d\s\-\(\)]{7,}", "label": "tech: poziv na sumnjiv telefon (ćir)", "weight": 30},
]

# Kompajlirani regex za performanse
_COMPILED_PATTERNS = [
    {**p, "regex": re.compile(p["pattern"], re.IGNORECASE | re.UNICODE)}
    for p in PHISHING_PATTERNS
]

# Urgentni modifikatori koji pojačavaju skor (latinica + ćirilica)
URGENCY_AMPLIFIERS = [
    r"\b(NEMOJTE|НЕМОЈТЕ)\s+(IGNORISATI|ИГНОРИСАТИ)\b",
    r"\b(OBAVEZNO|ОБАВЕЗНО)\b",
    r"\b(IMEDIJATNO|ИМЕДИЈАТНО)\b",
    r"\b(BEZ|БЕЗ)\s+(ODLAGANJA|ОДЛАГАЊА)\b",
    r"\b(TREBATE|ТРЕБАТЕ)\s+(ODMAH|ОДМАХ)\b",
    r"\b(AKO|АКО)\s+(NE|НЕ)\s+(ODGOVORITE|ОДГОВОРИТЕ)\b",
    r"\b(VAŠ|ВАШ)\s+(NALOG|НАЛОГ)\s+(ĆE|ЋЕ)\s+(BITI|БИТИ)\b",
]
_COMPILED_AMPLIFIERS = [re.compile(p, re.IGNORECASE | re.UNICODE) for p in URGENCY_AMPLIFIERS]


# ─── MAIN FUNCTION ────────────────────────────────────────────────────────────

def analyze_text(
    subject: str = "",
    body_plain: str = "",
    body_html: str = ""
) -> TextAnalysisResult:
    """
    Analizira tekst emaila i vraća TextAnalysisResult.
    """
    body_text = _strip_html(body_html) if body_html else ""
    full_text = f"{subject} {body_plain} {body_text}".strip()

    if not full_text:
        return TextAnalysisResult()

    matched_keywords = []
    score = 0
    logger.info(f"BODY PREVIEW: '{body_plain[:200]}'")

    # ─── KEYWORD MATCHING ────────────────────────────────────────────────────
    for pattern_def in _COMPILED_PATTERNS:
        if pattern_def["regex"].search(full_text):
            matched_keywords.append(pattern_def["label"])
            score += pattern_def["weight"]

    # ─── URGENCY AMPLIFIERS ──────────────────────────────────────────────────
    urgency_count = sum(
        1 for amp in _COMPILED_AMPLIFIERS if amp.search(full_text)
    )
    urgency_score = min(urgency_count / 3.0, 1.0)
    score += urgency_count * 10

    # ─── BONUS SIGNALS ───────────────────────────────────────────────────────
    if _capslock_ratio(full_text) > 0.3:
        score += 15
        matched_keywords.append("tekst: previše velikih slova")

    if _has_language_mixing(full_text):
        score += 10
        matched_keywords.append("tekst: mešanje jezika (sr/en)")

    detected_lang = _detect_language(full_text)

    # ─── SIMILARITY SCORE ────────────────────────────────────────────────────
    sim_score = 0.0
    try:
        from app.services.similarity_service import compute_similarity_score
        sim_score, raw_sim, closest = compute_similarity_score(full_text)
        sim_score_100 = sim_score * 100
        if sim_score_100 > score:
            score = int((score + sim_score_100) / 2)
        logger.info(f"Similarity: raw={raw_sim:.3f} → skor {sim_score_100:.1f}")
        logger.info(f"Similarity score: {sim_score_100:.1f}, closest: {closest[:50]}")
    except Exception as e:
        logger.warning(f"Similarity servis nije dostupan: {e}")

    return TextAnalysisResult(
        detected_language=detected_lang,
        urgency_score=round(urgency_score, 2),
        matched_keywords=list(set(matched_keywords)),
        similarity_score=sim_score,  # ← 0-1, Pydantic je zadovoljan
        raw_similarity=raw_sim,
        score=min(score, 100),
    )


# ─── HELPERS ─────────────────────────────────────────────────────────────────

def _strip_html(html: str) -> str:
    """Uklanja HTML tagove — prosta regex implementacija."""
    # Ukloni script i style tagove sa sadržajem
    html = re.sub(r'<(script|style)[^>]*>.*?</(script|style)>', ' ', html,
                  flags=re.DOTALL | re.IGNORECASE)
    # Ukloni sve tagove
    html = re.sub(r'<[^>]+>', ' ', html)
    # Dekodiraj HTML entities
    html = html.replace('&nbsp;', ' ').replace('&amp;', '&').replace(
        '&lt;', '<').replace('&gt;', '>').replace('&quot;', '"')
    return re.sub(r'\s+', ' ', html).strip()


def _capslock_ratio(text: str) -> float:
    """Vraća udeo velikih slova u tekstu."""
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if c.isupper()) / len(letters)


def _has_language_mixing(text: str) -> bool:
    """
    Detektuje mešanje srpskog i engleskog — karakteristično za preveden phishing.
    """
    english_words = re.findall(
        r'\b(click|here|account|verify|password|login|update|confirm|urgent)\b',
        text, re.IGNORECASE
    )
    serbian_words = re.findall(
        r'\b(nalog|налог|lozinka|лозинка|potvrdi|потврди|kliknite|кликните|hitno|хитно|banka|банка|transakcija|трансакција)\b',
        text, re.IGNORECASE
    )
    return bool(english_words and serbian_words)


def _detect_language(text: str) -> str:
    """
    Prosta heuristika za detekciju srpskog/hr/bs.
    Za produkciju koristiti langdetect.
    """
    # Čirilica je siguran znak srpskog
    if re.search(r'[а-яА-ЯёЁ]', text):
        return 'sr'
    
    sr_markers = [
        'što', 'koji', 'zbog', 'kako', 'gdje', 'nije', 'vaš', 'nalog',
        'poštovani', 'transakcija', 'uspešno', 'obavljena', 'srdačan', 'pozdrav',
        'molimo', 'potrebno', 'potvrda', 'korisnički', 'lozinka', 'hitno',
        'neodložno', 'banka', 'račun', 'paket', 'dostava'
    ]
    en_markers = ['the', 'and', 'you', 'your', 'this', 'that', 'have', 'with', 'account', 'password']

    text_lower = text.lower()
    sr_count = sum(1 for w in sr_markers if f' {w} ' in text_lower or text_lower.startswith(f'{w} ') or text_lower.endswith(f' {w}'))
    en_count = sum(1 for w in en_markers if f' {w} ' in text_lower or text_lower.startswith(f'{w} ') or text_lower.endswith(f' {w}'))

    if sr_count > 0:  # Ako ima BILO KOJI srpski marker, to je sr
        return 'sr'
    if en_count > sr_count:
        return 'en'
    return 'unknown'