# PhishGuard Chrome Extension

Automatska detekcija phishing emailova direktno u Gmail-u.

## Instalacija (Developer Mode)

### 1. Pokreni PhishGuard Backend

```bash
cd phishguard
uvicorn app.main:app --reload --port 8001
```

Backend mora da radi na `http://localhost:8001`.

---

### 2. Učitaj Extension u Chrome

1. Otvori Chrome → **chrome://extensions**
2. Uključi **Developer mode** (toggle gore desno)
3. Klikni **Load unpacked**
4. Izaberi `chrome-extension` folder
5. ✅ PhishGuard extension je sada aktivan!

---

### 3. Testiraj u Gmail-u

1. Idi na https://mail.google.com
2. Otvori bilo koji email
3. **PhishGuard automatski skenira** — vidiš banner na vrhu:
   - 🚨 Crveni = OPASAN
   - ⚠️ Žuti = SUMNJIV  
   - ✅ Zeleni = BEZBEDAN

---

## Kako Radi

```
Gmail Email
    ↓
Extension čita DOM (subject, sender, body)
    ↓
Šalje na Backend API
    ↓
Analiza (Header, Text, URL, LLM)
    ↓
Prikazuje Warning Banner u Gmail-u
```

---

## Features

- ✅ **Automatsko skeniranje** — Čim otvoriš email
- ✅ **Real-time analiza** — Backend analiza u pozadini
- ✅ **Lokalni jezici** — Srpski/Hrvatski/Bosanski phishing detekcija
- ✅ **Vizuelni warning** — Crveni/žuti/zeleni banner
- ✅ **Detaljna analiza** — Klikni "Detalji" za breakdown

---

## Troubleshooting

**Extension ne radi:**
- Proveri da li backend radi: http://localhost:8001/docs
- Refresh Gmail stranicu (F5)
- Otvori DevTools (F12) → Console → proveri da li ima grešaka

**CORS greška:**
- Proveri da backend ima `allow_origins=["*"]` u CORS middleware

**Banner se ne pojavljuje:**
- Otvori DevTools → Console → trebalo bi da vidiš "🛡️ PhishGuard loaded"
- Proveri Network tab — da li poziva `/api/v1/analyze`

---

## Development

Edit `content.js` i refresh extension:
1. chrome://extensions
2. Klikni refresh ikonu na PhishGuard extension
3. Refresh Gmail (F5)

---

## Demo za Hakaton

1. Pokreni backend
2. Load extension
3. Otvori Gmail → napravi test email sa phishing sadržajem
4. PhishGuard pokazuje crveni banner 🚨
5. Klikni "Detalji" → vidiš kompletnu analizu

**WOW faktor:** Email se skenira AUTOMATSKI — nema klikova, nema upload-a!
