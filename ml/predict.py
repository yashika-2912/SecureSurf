"""Command-line phishing prediction for ZeroPhish."""

from __future__ import annotations

import argparse
from pathlib import Path

import joblib

from feature_extractor import extract_features_frame


def load_model(model_path: Path) -> dict:
    if not model_path.exists():
        raise FileNotFoundError(f"Model file not found: {model_path}. Run train_model.py first.")
    return joblib.load(model_path)


def predict_url(url: str, model_path: Path = Path("ml/models/zerophish_model.joblib")) -> dict:
    payload = load_model(model_path)
    model = payload["model"]
    features = extract_features_frame([url])
    probability = float(model.predict_proba(features)[0][1])
    prediction = "phishing" if probability >= 0.5 else "legitimate"

    return {
        "url": url,
        "prediction": prediction,
        "confidence": probability if prediction == "phishing" else 1 - probability,
        "phishing_probability": probability,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Predict whether a URL is phishing.")
    parser.add_argument("url", help="URL to classify.")
    parser.add_argument("--model", default="ml/models/zerophish_model.joblib", type=Path)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    try:
        result = predict_url(args.url, args.model)
    except Exception as exc:
        raise SystemExit(f"Prediction failed: {exc}") from exc

    print(f"URL: {result['url']}")
    print(f"Prediction: {result['prediction']}")
    print(f"Confidence: {result['confidence']:.2%}")
    print(f"Phishing probability: {result['phishing_probability']:.2%}")


if __name__ == "__main__":
    main()
