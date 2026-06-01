"""Model loading and prediction helpers for the ZeroPhish API."""

from __future__ import annotations

from pathlib import Path

import joblib

from ml.feature_extractor import extract_features, extract_features_frame


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL_PATH = ROOT / "ml" / "models" / "zerophish_model.joblib"


class ModelUnavailableError(RuntimeError):
    """Raised when the trained classifier has not been generated yet."""


def load_model(model_path: Path = DEFAULT_MODEL_PATH):
    if not model_path.exists():
        raise ModelUnavailableError(f"Trained model not found at {model_path}. Run python ml/train_model.py first.")
    payload = joblib.load(model_path)
    return payload["model"]


def explain_url(url: str) -> list[str]:
    features = extract_features(url)
    reasons: list[str] = []

    if features["has_ip_address"]:
        reasons.append("Uses an IP address instead of a domain name")
    if features["has_at_symbol"]:
        reasons.append("Contains an @ symbol often used to hide the real destination")
    if features["has_hyphen"]:
        reasons.append("Domain contains hyphens, a common impersonation pattern")
    if features["num_subdomains"] >= 2:
        reasons.append("Uses multiple subdomains that may obscure the real domain")
    if features["suspicious_keyword_count"]:
        reasons.append("Contains suspicious keywords such as login, verify, secure, bank, or update")
    if not features["has_https"]:
        reasons.append("Does not use HTTPS")

    return reasons or ["No high-risk lexical indicators found"]


def predict_with_model(model, url: str) -> dict:
    features = extract_features_frame([url])
    phishing_probability = float(model.predict_proba(features)[0][1])
    prediction = "phishing" if phishing_probability >= 0.5 else "legitimate"
    confidence = phishing_probability if prediction == "phishing" else 1 - phishing_probability

    if phishing_probability >= 0.8:
        risk_level = "malicious"
    elif phishing_probability >= 0.45:
        risk_level = "suspicious"
    else:
        risk_level = "safe"

    return {
        "prediction": prediction,
        "confidence": round(confidence, 4),
        "risk_level": risk_level,
        "reasons": explain_url(url),
    }
