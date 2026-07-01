"""
Similarity Service
------------------
Koristi sentence-transformers za multilingual phishing detekciju.
Model: paraphrase-multilingual-mpnet-base-v2
Podržava: srpski, hrvatski, bosanski, engleski
"""

import logging
from functools import lru_cache
import numpy as np

logger = logging.getLogger(__name__)

# Phishing template poruke na srpskom/hr/bs
# Ovo su "zlatni standardi" — novi email se poredi sa njima
PHISHING_TEMPLATES = [
    # ── NALOG / PRISTUP (latinica) ────────────────────────────────────────────
    "Vaš nalog je blokiran. Kliknite ovde da potvrdite identitet u roku od 24 sata.",
    "Obaveštavamo vas da je vaš nalog suspendovan zbog sumnjive aktivnosti.",
    "Hitno: potvrdite svoje lične podatke ili će nalog biti zatvoren.",
    "Nismo mogli da pristupimo vašem sandučetu. Verifikujte nalog odmah.",
    "Vaš nalog će biti trajno zaključan ukoliko ne potvrdite podatke u roku od 48 sati.",
    "Poštovani korisniče, vaš nalog je privremeno obustavljen. Kliknite na link ispod.",

    # ── NALOG / PRISTUP (ćirilica) ────────────────────────────────────────────
    "Детектована је неовлашћена пријава на ваш налог. Потврдите идентитет одмах.",
    "Хитно: потврдите своје личне податке или ће налог бити затворен.",
    "Нисмо могли да приступимо вашем сандучету. Верификујте налог одмах.",
    "Ваш налог ће бити трајно закључан ако не потврдите податке у року од 48 сати.",
    "Поштовани корисниче, ваш налог је привремено обустављен. Кликните на линк.",
    "Последње упозорење: верификујте налог у року од 24 сата или ће бити обрисан.",

    # ── BANKA / FINANSIJE (latinica) ──────────────────────────────────────────
    "Banka vas obaveštava o neovlašćenoj transakciji sa vašeg računa.",
    "Vaša kreditna kartica je privremeno blokirana. Unesite PIN kod za reaktivaciju.",
    "Detektovana je sumnjiva uplata. Potvrdite zaštitni kod odmah.",
    "Raiffeisen banka: vaš račun je zamrznut zbog sigurnosnih razloga.",
    "UniCredit banka: potrebna je hitna verifikacija vašeg platnog naloga.",
    "Vaš račun je blokiran zbog neovlašćene transakcije. Verifikujte CVV kod.",

    # ── BANKA / FINANSIJE (ćirilica) ──────────────────────────────────────────
    "Банка обавештава да је са вашег рачуна извршена сумњива трансакција.",
    "Ваша кредитна картица је привремено блокирана. Унесите ПИН код за реактивацију.",
    "Детектована је сумњива уплата са вашег рачуна. Потврдите заштитни код одмах.",
    "Рајфајзен банка: ваш рачун је замрзнут због безбедносних разлога.",
    "Ваш рачун је блокиран због неовлашћене трансакције. Верификујте ЦВВ код.",
    "Unicredit банка: потребна је хитна верификација вашег платног налога.",

    # ── NAGRADA / DOBITAK (latinica) ──────────────────────────────────────────
    "Čestitamo! Vi ste dobitnik nagrade. Preuzmite nagradu klikom na link.",
    "Slučajno ste odabrani za besplatan iPhone. Kliknite ovde.",
    "Vaša nagrada vas čeka. Popunite podatke da biste je preuzeli.",
    "Obaveštavamo vas da ste dobitnik posebne nagrade u iznosu od 5000 EUR.",

    # ── NAGRADA / DOBITAK (ćirilica) ──────────────────────────────────────────
    "Честитамо! Ви сте добитник награде. Преузмите награду кликом на линк.",
    "Случајно сте одабрани за бесплатан iPhone. Кликните овде да преузмете.",
    "Ваша награда вас чека. Попуните податке да бисте је преузели.",
    "Обавештавамо вас да сте добитник посебне награде у износу од 5000 ЕУР.",

    # ── DOSTAVA / PAKET (latinica) ────────────────────────────────────────────
    "Vaš paket je zadržan na carini. Platite carinsku taksu da biste ga primili.",
    "Pošta Srbije: paket čeka na preuzimanje. Potvrdite adresu dostave.",
    "BEX Express: vaša pošiljka nije mogla biti dostavljena. Potvrdite adresu.",
    "City Express: paket je zadržan. Kliknite da biste zakazali ponovnu dostavu.",

    # ── DOSTAVA / PAKET (ćirilica) ────────────────────────────────────────────
    "Ваш пакет је задржан на царини. Платите царинску таксу да бисте га примили.",
    "Пошта Србије: пакет чека на преузимање. Потврдите адресу доставе.",
    "БЕX Eкспрес: ваша пошиљка није могла бити достављена. Потврдите адресу.",
    "Ваш пакет је задржан. Кликните да бисте заказали поновну доставу.",

    # ── KREDIT / 419 SCAM (latinica) ──────────────────────────────────────────
    "Nudimo lične i poslovne kredite sa kamatnom stopom od 3%. Popunite formular.",
    "Odobravamo kredite svim građanima regiona. Iznos kredita: Trajanje: Telefon:",
    "Poštovani, da li vam je potreban kredit? Kontaktirajte nas za investicione kredite.",
    "Puno ime: Zemlja: Iznos kredita: Namena kredita: Telefon: Pošaljite nam podatke.",
    "Gospodin Villijams Mejson nudi kredite uz kamatu od 2%. Čekamo vašu poštu.",

    # ── KREDIT / 419 SCAM (ćirilica) ──────────────────────────────────────────
    "Нудимо личне и пословне кредите са каматном стопом од 3%. Попуните формулар.",
    "Одобравамо кредите свим грађанима региона. Износ кредита: Трајање: Телефон:",
    "Поштовани, да ли вам је потребан кредит? Контактирајте нас за инвестиционе кредите.",
    "Пуно Име: Земља: Износ кредита: Намена кредита: Телефон: Пошаљите нам податке.",
    "Господин Вилијамс Мејсон нуди кредите уз камату од 2%. Чекамо вашу пошту.",

    # ── TECH SUPPORT SCAM (latinica) ──────────────────────────────────────────
    "Microsoft upozorava: vaš računar je zaražen virusom. Pozovite nas odmah.",
    "Apple Security: vaš uređaj je kompromitovan. Kontaktirajte tehničku podršku.",
    "Vaša IP adresa je detektovana kao izvor malware napada. Hitno delovanje potrebno.",
    "Windows Defender je otkrio pretnju. Nazovite Microsoft podršku: +1-800-xxx-xxxx.",

    # ── TECH SUPPORT SCAM (ćirilica) ──────────────────────────────────────────
    "Мајкрософт упозорава: ваш рачунар је заражен вирусом. Позовите нас одмах.",
    "Ваш уређај је компромитован. Контактирајте Аpple техничку подршку одмах.",
    "Ваша ИП адреса је детектована као извор малвер напада. Хитно деловање потребно.",
    "Виндовс Дефендер је открио претњу на вашем рачунару. Назовите подршку одмах.",

    # ── SPOOFING / LAŽNI POŠILJALAC ───────────────────────────────────────────
    "Microsoft Security team: your account has been compromised. Verify now.",
    "Dear customer, your PayPal account has been limited. Click here to restore access.",
    "Support team: unusual sign-in activity detected. Confirm your identity immediately.",
    "Poštovani, vaš Microsoft nalog je blokiran. Kliknite ovde za verifikaciju.",
    "Поштовани, ваш Мајкрософт налог је блокиран. Кликните овде за верификацију.",

    # ── GENERIČKI PHISHING (latinica) ─────────────────────────────────────────
    "Kliknite ovde da biste verifikovali vaš nalog i izbegli suspenziju.",
    "Urgentno: vaši podaci su kompromitovani. Promenite lozinku odmah.",
    "Poštovani korisniče, potrebno je da potvrdite vaše korisničke podatke.",
    "Vaši podaci za prijavu su netačni. Ažurirajte ih klikom na link ispod.",
    "Poslednje upozorenje: verifikujte nalog u roku od 24 sata ili će biti obrisan.",

    # ── GENERIČKI PHISHING (ćirilica) ─────────────────────────────────────────
    "Кликните овде да бисте верификовали ваш налог и избегли суспензију.",
    "Ургентно: ваши подаци су компромитовани. Промените лозинку одмах.",
    "Поштовани корисниче, потребно је да потврдите ваше корисничке податке.",
    "Ваши подаци за пријаву су нетачни. Ажурирајте их кликом на линк испод.",
    "Молимо вас да кликнете на линк испод и поново унесете исправне податке за пријаву.",
    "Кликните овде и верификујте свој налог како бисте избегли затварање.",

    # ── SOCIJALNI INŽENJERING (latinica) ──────────────────────────────────────
    "Ovo je poverljiva poruka. Nemojte je deliti sa drugima. Odgovorite hitno.",
    "Samo vi ste odabrani za ovu ekskluzivnu ponudu. Ne propustite priliku.",
    "Nasljedstvo u iznosu od 2.5 miliona EUR čeka na prenos. Kontaktirajte nas.",
    "Prenos sredstava od 500,000 USD zahteva vašu saradnju. Detalji u prilogu.",

    # ── SOCIJALNI INŽENJERING (ćirilica) ──────────────────────────────────────
    "Ово је поверљива порука. Немојте је делити са другима. Одговорите хитно.",
    "Само ви сте одабрани за ову ексклузивну понуду. Не пропустите прилику.",
    "Наследство у износу од 2.5 милиона ЕУР чека на пренос. Контактирајте нас.",
    "Пренос средстава од 500.000 УСД захтева вашу сарадњу. Детаљи у прилогу.",
    "Ово је поверљива информација. Немојте говорити никоме. Одговорите одмах.",
]

@lru_cache(maxsize=1)
def _load_model():
    """Učitava model jednom i kešira u memoriji."""
    try:
        from sentence_transformers import SentenceTransformer
        logger.info("Učitavam sentence-transformer model...")
        model = SentenceTransformer('paraphrase-multilingual-mpnet-base-v2')
        logger.info("✅ Model učitan uspešno")
        return model
    except ImportError:
        logger.warning("sentence-transformers nije instaliran")
        return None
    except Exception as e:
        logger.error(f"Greška pri učitavanju modela: {e}")
        return None

@lru_cache(maxsize=1)
def _get_template_embeddings():
    """Preračunava embeddings za template poruke jednom."""
    model = _load_model()
    if model is None:
        return None
    return model.encode(PHISHING_TEMPLATES, convert_to_numpy=True)

def compute_similarity_score(text: str) -> tuple[float, float, str]:
    """
    Poredi tekst emaila sa phishing template-ima.

    Vraća:
        (similarity_score 0-1 konvertovani skor, raw_similarity 0-1, najbliži template)
    """
    if not text or len(text.strip()) < 10:
        return 0.0, 0.0, ""

    model = _load_model()
    if model is None:
        return 0.0, 0.0, ""

    template_embeddings = _get_template_embeddings()
    if template_embeddings is None:
        return 0.0, 0.0, ""

    try:
        # Embed input tekst
        text_embedding = model.encode([text[:512]], convert_to_numpy=True)

        # Cosine similarity sa svim template-ima
        similarities = _cosine_similarity_batch(text_embedding[0], template_embeddings)

        max_idx = int(np.argmax(similarities))
        max_similarity = float(similarities[max_idx])
        closest_template = PHISHING_TEMPLATES[max_idx]

        # Konvertuj similarity (0-1) u skor (0-100)
        if max_similarity < 0.35:
            score = 0.0
        elif max_similarity < 0.55:
            score = (max_similarity - 0.35) / 0.20 * 40   # 0→40
        else:
            score = 40 + (max_similarity - 0.55) / 0.45 * 60  # 40→100

        logger.info(f"Similarity: raw={max_similarity:.3f} → skor {score:.0f}")
        return round(score / 100, 3), round(max_similarity, 3), closest_template

    except Exception as e:
        logger.error(f"Greška u similarity računanju: {e}")
        return 0.0, 0.0, ""

def _cosine_similarity_batch(vec: np.ndarray, matrix: np.ndarray) -> np.ndarray:
    """Cosine similarity jednog vektora sa matricom."""
    vec_norm = vec / (np.linalg.norm(vec) + 1e-9)
    matrix_norm = matrix / (np.linalg.norm(matrix, axis=1, keepdims=True) + 1e-9)
    return matrix_norm @ vec_norm