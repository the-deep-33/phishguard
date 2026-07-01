"""
PhishGuard API
--------------
Pokretanje: uvicorn app.main:app --reload
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers.analysis import router as analysis_router
from dotenv import load_dotenv
load_dotenv()

# ─── LOGGING ─────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


# ─── LIFESPAN ────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown logika."""
    logger.info("🚀 PhishGuard API se startuje...")
    # Ovde možeš preloadovati sentence-transformer model
    # from app.services.similarity_service import load_model
    # await load_model()
    yield
    logger.info("PhishGuard API se gasi.")


# ─── APP ─────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="PhishGuard API",
    description="Detekcija phishing emailova za lokalne jezike (srpski, hrvatski, bosanski)",
    version="0.1.0",
    lifespan=lifespan,
)

# CORS — dozvoli Chrome extension i lokalni razvoj
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "chrome-extension://*",
        "moz-extension://*",
        "http://localhost:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://localhost:8001",
        "http://127.0.0.1:8001",
        "http://localhost:8003",
        "http://127.0.0.1:8003",
        "http://localhost:8004",
        "http://127.0.0.1:8004",
        "http://localhost:8005",
        "http://127.0.0.1:8005",
        "*",  # ← Dodaj ovo za sada (za dev)
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── ROUTERS ─────────────────────────────────────────────────────────────────
app.include_router(analysis_router)


# ─── ROOT ────────────────────────────────────────────────────────────────────
@app.get("/", include_in_schema=False)
async def root():
    return {
        "service": "PhishGuard",
        "docs": "/docs",
        "health": "/api/v1/health",
    }
