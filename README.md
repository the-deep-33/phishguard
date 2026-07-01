# PhishGuard

Phishing email detection for South Slavic languages (Serbian, Croatian, Bosnian). Built for the 201:GO! Hackathon, February 2026, Belgrade.

## Overview

PhishGuard analyzes an email through four independent components, each producing a partial risk score. A deterministic orchestrator combines these into a weighted final verdict. An optional LLM layer generates a plain-language explanation on top of the verdict; the system runs fully without it.

The scoring is rule-based and reproducible, not delegated to a model. The LLM does not decide the verdict.

## Architecture
POST /api/v1/analyze
|
|-- Email parser (raw .eml or Gmail API payload)
|
|-- [parallel]
|     Header analysis      SPF/DKIM/DMARC, Reply-To mismatch, typosquatting
|     Text analysis        regex rules (sr/hr/bs) + multilingual similarity
|     URL analysis         VirusTotal, Google Safe Browsing, heuristics
|     Attachment analysis  olevba VBA macro scan
|
|-- Orchestrator (weighted average -> verdict)
|
|-- LLM explanation layer (optional; Claude/OpenAI)

### Scoring

Each component returns a score from 0 to 100. The orchestrator computes a weighted average:

| Component | Weight |
|---|---|
| Header | 25% |
| Text | 25% |
| URL | 30% |
| Attachment | 20% |

A confirmed malicious URL forces the score to 100 as a critical override.

Verdicts: 0 to 34 safe, 35 to 69 suspicious, 70 and above dangerous.

## Components

### Header analysis
Checks SPF, DKIM, and DMARC results, Reply-To mismatch, display-name spoofing, brand typosquatting (for example imitations of known banks), and domain age.

### Text analysis
Two signals combined. A rule engine with over 150 regex patterns tuned for Serbian, Croatian, and Bosnian, covering both Latin and Cyrillic scripts. Plus semantic similarity: incoming text is embedded with a pretrained multilingual sentence-transformer (`paraphrase-multilingual-mpnet-base-v2`) and compared by cosine similarity against a base of known phishing templates. No custom model was trained; the pretrained model already handles South Slavic text, and there is not enough labeled local phishing data to justify training one.

### URL analysis
Checks extracted URLs against VirusTotal (70+ engines) and Google Safe Browsing, plus heuristics for suspicious TLDs, excessive subdomains, and HTTP on financial domains. A CDN whitelist prevents false positives on legitimate content-delivery domains.

### Attachment analysis
Scans Office attachments with olevba for VBA macros, flagging auto-execution triggers (`AutoOpen`, `Document_Open`), shell calls, and embedded PowerShell.

## Quick start

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env              # then add your API keys to .env

uvicorn app.main:app --reload --port 8000
```

API docs: http://localhost:8000/docs

## API keys

Copy `.env.example` to `.env` and fill in the keys you have. The core scoring works without the LLM keys; only the natural-language explanation layer requires them.

| Service | Purpose | Required |
|---|---|---|
| VirusTotal | URL and hash reputation | Recommended |
| Google Safe Browsing | URL blacklist | Recommended |
| Anthropic or OpenAI | LLM explanation layer | Optional |

Keys live only in `.env`, which is gitignored and never committed.

## Project structure
phishguard/
├── app/
│   ├── main.py                    # FastAPI entry point
│   ├── models/email_models.py     # Pydantic request/response models
│   ├── routers/analysis.py        # API routes
│   ├── services/
│   │   ├── orchestrator.py        # parallel pipeline + weighted scoring
│   │   ├── header_analysis.py
│   │   ├── text_analysis.py
│   │   ├── url_analysis.py
│   │   ├── attachment_analysis.py
│   │   ├── similarity_service.py  # multilingual embedding similarity
│   │   └── llm_service.py         # optional explanation layer
│   └── utils/email_parser.py      # .eml parsing + URL extraction
├── chrome-extension/              # Gmail integration (MV3)
├── tests/
├── requirements.txt
└── .env.example

## Chrome extension

A Manifest V3 extension that analyzes emails in Gmail in real time by calling the local API. Malicious links are struck through and their `href` removed, with a `MutationObserver` preventing Gmail from restoring them; suspicious links get a warning outline. A banner shows the verdict with a details view.

## Tech stack

Backend: Python, FastAPI, asyncio, oletools, python-whois
Frontend: vanilla JS, Chrome Extension MV3
External services: VirusTotal, Google Safe Browsing
AI/ML: Sentence Transformers (pretrained multilingual embeddings), optional Anthropic/OpenAI for explanations