import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.api.routes.lists import router as lists_router
from app.core.url_security import UrlRejected
from app.schemas.analyze import AnalyzeRequest
from app.services import feed_check
from app.services.analyzer import analyze_website

logger = logging.getLogger("probeon")

# Change without editing code:  PROBEON_RATE="120/minute" python -m uvicorn ...
RATE = os.getenv("PROBEON_RATE", "60/minute")

limiter = Limiter(key_func=get_remote_address)

@asynccontextmanager
async def lifespan(_app):
    feed_check._ensure()          # start downloading the phishing feed hashes in the background
    yield


app = FastAPI(
    title="Probeon API",
    version="1.0.0",
    description="AI Trust Intelligence Platform",
    lifespan=lifespan,
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.include_router(lists_router)

# Dev origins for the future frontend. Replace with the real domain in production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/")
def home():
    return {"message": "Welcome to Probeon 🚀"}


@app.post("/analyze")
@limiter.limit(RATE)
def analyze(request: Request, body: AnalyzeRequest):
    try:
        return analyze_website(body.url)
    except UrlRejected as e:
        raise HTTPException(status_code=400, detail={"error": e.code, "message": e.message})
    except Exception:
        logger.exception("Analysis failed")
        raise HTTPException(status_code=500, detail={"error": "analysis_failed",
                                                     "message": "Analysis failed. Please try again."})
