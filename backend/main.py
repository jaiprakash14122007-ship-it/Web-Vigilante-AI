"""FastAPI backend for WEB-VIGILANTE AI."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from backend.feature_extraction import validate_and_normalize_url
from backend.model import DEFAULT_MODEL_PATH, URLSecurityModel

# Configure privacy-conscious logger (never logs full query strings or headers)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("web_vigilante.api")

APP_VERSION = "1.0.0"
INFERENCE_TIMEOUT_SECONDS = float(os.getenv("WV_INFERENCE_TIMEOUT_SEC", "5.0"))
RATE_LIMIT_REQUESTS = int(os.getenv("WV_RATE_LIMIT_PER_MIN", "180"))
RATE_LIMIT_WINDOW_SECONDS = 60.0

# Restrict CORS to browser extension origins (Chrome/Edge/Brave/Opera/Firefox) and local loopback.
ALLOWED_ORIGIN_REGEX = (
    r"^(chrome-extension://[a-z]{32}|"
    r"moz-extension://[0-9a-fA-F-]+|"
    r"http://127\.0\.0\.1(:\d+)?|"
    r"http://localhost(:\d+)?)$"
)


class SlidingWindowRateLimiter:
    """Simple in-memory per-client sliding window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, client_key: str) -> tuple[bool, int]:
        now = time.monotonic()
        bucket = self._buckets[client_key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
            return False, retry_after

        bucket.append(now)
        return True, 0


class AnalyzeRequest(BaseModel):
    """Incoming payload for URL security analysis."""

    url: str = Field(..., min_length=1, max_length=2048, description="HTTP/HTTPS URL to analyze")

    @field_validator("url")
    @classmethod
    def sanitize_url(cls, value: str) -> str:
        return validate_and_normalize_url(value)


class AnalyzeResponse(BaseModel):
    """Security classification response returned to the browser extension."""

    url: str
    domain: str
    classification: str
    risk_score: int
    confidence: int
    malicious_probability: float
    reasons: List[str]
    suspicious_features: Dict[str, Any]
    recommendation: str
    analyzed_at: str


class HealthResponse(BaseModel):
    """Health check response."""

    status: str
    service: str
    version: str
    model_loaded: bool
    timestamp: str


rate_limiter = SlidingWindowRateLimiter(
    max_requests=RATE_LIMIT_REQUESTS,
    window_seconds=RATE_LIMIT_WINDOW_SECONDS,
)


def _get_or_load_model(app: FastAPI) -> Optional[URLSecurityModel]:
    model = getattr(app.state, "security_model", None)
    if model is not None and model.is_loaded:
        return model

    model_path = os.getenv("WV_MODEL_PATH", str(DEFAULT_MODEL_PATH))
    try:
        loaded = URLSecurityModel(model_path=model_path)
        app.state.security_model = loaded
        app.state.model_error = None
        return loaded
    except Exception as exc:  # pragma: no cover - defensive runtime guard
        logger.error("Failed to load ML model: %s", type(exc).__name__)
        app.state.security_model = None
        app.state.model_error = "Security classification model is currently unavailable."
        return None


@asynccontextmanager
async def lifespan(app: FastAPI):
    _get_or_load_model(app)
    yield


app = FastAPI(
    title="WEB-VIGILANTE AI Backend",
    description="Intelligent URL classification API powered by a Random Forest model.",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=ALLOWED_ORIGIN_REGEX,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def enforce_rate_limit(request: Request, call_next):
    if request.url.path == "/analyze" and request.method == "POST":
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = rate_limiter.allow(client_ip)
        if not allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "error": "rate_limit_exceeded",
                    "message": "Too many analysis requests. Please wait briefly before retrying.",
                },
                headers={"Retry-After": str(retry_after)},
            )
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError):
    messages = []
    for err in exc.errors():
        msg = err.get("msg", "Invalid input")
        if msg.startswith("Value error, "):
            msg = msg[len("Value error, ") :]
        messages.append(msg)
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "invalid_url",
            "message": "; ".join(messages) if messages else "Invalid request payload.",
        },
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, str) else "Request failed."
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": "request_error", "message": detail},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception):
    # Never expose internal tracebacks or filesystem details to clients.
    logger.error("Unhandled API exception: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "internal_error",
            "message": "An unexpected error occurred while processing the request.",
        },
    )


@app.get("/health", response_model=HealthResponse)
async def health_check(request: Request) -> HealthResponse:
    model = _get_or_load_model(request.app)
    is_loaded = model is not None and model.is_loaded
    return HealthResponse(
        status="ok" if is_loaded else "degraded",
        service="WEB-VIGILANTE AI",
        version=APP_VERSION,
        model_loaded=is_loaded,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@app.get("/model-info")
async def model_info(request: Request) -> Dict[str, Any]:
    model = _get_or_load_model(request.app)
    if model is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Security model is not loaded. Run training before starting the API.",
        )
    return model.get_info()


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze_url(payload: AnalyzeRequest, request: Request) -> AnalyzeResponse:
    model = _get_or_load_model(request.app)
    if model is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Security model is not loaded. Please check backend setup.",
        )

    started = time.perf_counter()
    try:
        prediction = await asyncio.wait_for(
            asyncio.to_thread(model.predict, payload.url),
            timeout=INFERENCE_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError as exc:
        logger.warning("Analysis timed out")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="URL analysis timed out.",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    # Privacy-preserving log: domain + classification only (no full path/query params).
    logger.info(
        "Analyzed domain=%s classification=%s risk=%d elapsed_ms=%.1f",
        prediction.domain,
        prediction.classification,
        prediction.risk_score,
        elapsed_ms,
    )

    return AnalyzeResponse(
        url=prediction.url,
        domain=prediction.domain,
        classification=prediction.classification,
        risk_score=prediction.risk_score,
        confidence=prediction.confidence,
        malicious_probability=prediction.malicious_probability,
        reasons=prediction.reasons,
        suspicious_features=prediction.suspicious_features,
        recommendation=prediction.recommendation,
        analyzed_at=datetime.now(timezone.utc).isoformat(),
    )
