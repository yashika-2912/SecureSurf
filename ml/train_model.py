"""Train the ZeroPhish Random Forest URL classifier."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from feature_extractor import FEATURE_COLUMNS, extract_features_frame


LOGGER = logging.getLogger("zerophish.training")
LABEL_MAP = {"legitimate": 0, "phishing": 1, "safe": 0, "malicious": 1}


def load_dataset(path: Path) -> tuple[pd.Series, pd.Series]:
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    data = pd.read_csv(path)
    required = {"url", "label"}
    missing = required.difference(data.columns)
    if missing:
        raise ValueError(f"Dataset is missing required columns: {sorted(missing)}")

    labels = data["label"].astype(str).str.lower().map(LABEL_MAP)
    if labels.isna().any():
        bad_labels = sorted(data.loc[labels.isna(), "label"].unique())
        raise ValueError(f"Unsupported labels found: {bad_labels}. Use legitimate or phishing.")

    return data["url"].astype(str), labels.astype(int)


def train(dataset_path: Path, model_path: Path, test_size: float = 0.25, random_state: int = 42) -> dict:
    urls, labels = load_dataset(dataset_path)
    features = extract_features_frame(urls)

    x_train, x_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=test_size,
        random_state=random_state,
        stratify=labels,
    )

    model = RandomForestClassifier(
        n_estimators=250,
        max_depth=12,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(x_train, y_train)

    predictions = model.predict(x_test)
    metrics = {
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(y_test, predictions, zero_division=0),
        "recall": recall_score(y_test, predictions, zero_division=0),
        "f1": f1_score(y_test, predictions, zero_division=0),
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "feature_columns": FEATURE_COLUMNS,
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "feature_columns": FEATURE_COLUMNS, "metrics": metrics}, model_path)
    return metrics


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train the ZeroPhish phishing URL classifier.")
    parser.add_argument("--dataset", default="data/sample_urls.csv", type=Path, help="CSV with url,label columns.")
    parser.add_argument("--model", default="ml/models/zerophish_model.joblib", type=Path, help="Output model path.")
    return parser.parse_args()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = parse_args()
    try:
        metrics = train(args.dataset, args.model)
    except Exception:
        LOGGER.exception("Training failed")
        raise

    LOGGER.info("Model saved to %s", args.model)
    for key, value in metrics.items():
        LOGGER.info("%s: %s", key, value)


if __name__ == "__main__":
    main()
