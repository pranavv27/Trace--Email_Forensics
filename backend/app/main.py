"""FastAPI application entry point."""

import logging
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.accounts import router as accounts_router
from app.api.auth import router as auth_router
from app.api.dashboard import router as dashboard_router
from app.api.emails import router as emails_router
from app.config import get_settings
from app.database import Base, engine
import app.models  # noqa: F401 - ensure all models are registered

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("sentinelmail")

settings = get_settings()

# Simple in-memory sliding-window rate limiter per client IP
_rate_buckets: dict[str, list[float]] = defaultdict(list)


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables verified/created.")
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    description="AI-Powered Email Threat Detection, Geolocation & Digital Forensics Platform",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if request.url.path == "/health":
        return await call_next(request)
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    window_start = now - 60.0
    bucket = [ts for ts in _rate_buckets[client_ip] if ts > window_start]
    if len(bucket) >= settings.RATE_LIMIT_PER_MINUTE:
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please retry in a minute."},
        )
    bucket.append(now)
    _rate_buckets[client_ip] = bucket
    response: Response = await call_next(request)
    return response


@app.get("/health", tags=["Health"])
def health_check():
    return {"status": "ok", "app": settings.APP_NAME, "env": settings.APP_ENV}


app.include_router(auth_router)
app.include_router(accounts_router)
app.include_router(emails_router)
app.include_router(dashboard_router)
