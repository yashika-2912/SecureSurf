"""FastAPI application for the ZeroPhish phishing detection service."""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from time import time

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware

from backend.model_loader import ModelUnavailableError, load_model, predict_with_model
from backend.schemas import PredictRequest, PredictResponse, ScanRecord


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
LOGGER = logging.getLogger("zerophish.api")

app = FastAPI(
    title="ZeroPhish API",
    description="Machine learning API for real-time phishing URL detection.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MODEL = None
SCAN_HISTORY: deque[dict] = deque(maxlen=250)
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 60
REQUEST_LOG: dict[str, deque[float]] = defaultdict(deque)


@app.on_event("startup")
def startup() -> None:
    global MODEL
    try:
        MODEL = load_model()
        LOGGER.info("ZeroPhish model loaded successfully")
    except ModelUnavailableError as exc:
        LOGGER.warning("%s", exc)


def enforce_rate_limit(client_id: str) -> None:
    now = time()
    bucket = REQUEST_LOG[client_id]
    while bucket and now - bucket[0] > RATE_LIMIT_WINDOW_SECONDS:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Try again shortly.",
        )
    bucket.append(now)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "model_loaded": MODEL is not None}


@app.post("/predict", response_model=PredictResponse)
def predict(payload: PredictRequest, request: Request) -> PredictResponse:
    enforce_rate_limit(request.client.host if request.client else "unknown")
    if MODEL is None:
        raise HTTPException(status_code=503, detail="Model unavailable. Train the model before serving predictions.")

    url = str(payload.url)
    try:
        result = predict_with_model(MODEL, url)
    except Exception as exc:
        LOGGER.exception("Prediction failed for URL %s", url)
        raise HTTPException(status_code=500, detail="Prediction failed.") from exc

    record = {
        "url": url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **result,
    }
    SCAN_HISTORY.appendleft(record)
    LOGGER.info("Scanned URL url=%s prediction=%s confidence=%.4f", url, result["prediction"], result["confidence"])
    return PredictResponse(**result)


@app.get("/analytics/recent", response_model=list[ScanRecord])
def recent_scans(limit: int = 25) -> list[ScanRecord]:
    safe_limit = max(1, min(limit, 100))
    return [ScanRecord(**record) for record in list(SCAN_HISTORY)[:safe_limit]]


@app.get("/analytics/summary")
def analytics_summary() -> dict:
    total = len(SCAN_HISTORY)
    phishing = sum(1 for scan in SCAN_HISTORY if scan["prediction"] == "phishing")
    safe = total - phishing
    return {
        "total_scanned": total,
        "phishing_detections": phishing,
        "safe_urls": safe,
        "risk_distribution": {
            "safe": sum(1 for scan in SCAN_HISTORY if scan["risk_level"] == "safe"),
            "suspicious": sum(1 for scan in SCAN_HISTORY if scan["risk_level"] == "suspicious"),
            "malicious": sum(1 for scan in SCAN_HISTORY if scan["risk_level"] == "malicious"),
        },
    }


@app.get("/analytics/trends")
def analytics_trends(days: int = 7) -> dict:
    safe_days = max(1, min(days, 30))
    today = datetime.now(timezone.utc).date()
    start_day = today - timedelta(days=safe_days - 1)
    buckets = {
        start_day + timedelta(days=offset): {"safe": 0, "suspicious": 0, "malicious": 0}
        for offset in range(safe_days)
    }

    for scan in SCAN_HISTORY:
        timestamp = scan.get("timestamp")
        if not timestamp:
            continue

        try:
            scan_day = datetime.fromisoformat(timestamp).date()
        except ValueError:
            continue

        if scan_day not in buckets:
            continue

        risk_level = scan.get("risk_level", "safe")
        if risk_level not in buckets[scan_day]:
            risk_level = "malicious" if scan.get("prediction") == "phishing" else "safe"
        buckets[scan_day][risk_level] += 1

    return {
        "days": [
            {
                "day": day.isoformat(),
                "label": day.strftime("%b %d"),
                **counts,
            }
            for day, counts in buckets.items()
        ]
    }
