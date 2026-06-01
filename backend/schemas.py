"""Pydantic request and response models for the ZeroPhish API."""

from __future__ import annotations

from pydantic import BaseModel, Field, HttpUrl


class PredictRequest(BaseModel):
    url: HttpUrl = Field(..., examples=["https://example.com"])


class PredictResponse(BaseModel):
    prediction: str = Field(..., examples=["phishing"])
    confidence: float = Field(..., ge=0, le=1, examples=[0.93])
    risk_level: str = Field(..., examples=["malicious"])
    reasons: list[str]


class ScanRecord(PredictResponse):
    url: str
    timestamp: str
