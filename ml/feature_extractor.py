"""URL feature extraction utilities for the ZeroPhish detector."""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable
from urllib.parse import urlparse

import numpy as np
import pandas as pd


SUSPICIOUS_KEYWORDS = ("login", "verify", "secure", "bank", "update")
FEATURE_COLUMNS = [
    "url_length",
    "num_dots",
    "has_https",
    "has_ip_address",
    "has_at_symbol",
    "has_hyphen",
    "num_subdomains",
    "suspicious_keyword_count",
]


def normalize_url(url: str) -> str:
    """Return a parseable URL, adding a scheme when the input omits one."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")

    cleaned = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"http://{cleaned}"
    return cleaned


def _hostname(url: str) -> str:
    parsed = urlparse(normalize_url(url))
    return parsed.hostname or ""


def has_ip_address(url: str) -> int:
    """Detect whether the hostname is an IPv4 or IPv6 address."""
    host = _hostname(url)
    try:
        ipaddress.ip_address(host)
        return 1
    except ValueError:
        return 0


def count_subdomains(url: str) -> int:
    """Count subdomain labels, excluding common two-label domains."""
    host = _hostname(url)
    if not host or has_ip_address(url):
        return 0

    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return 0
    return len(labels) - 2


def count_suspicious_keywords(url: str, keywords: Iterable[str] = SUSPICIOUS_KEYWORDS) -> int:
    lowered = url.lower()
    return int(sum(1 for keyword in keywords if keyword in lowered))


def extract_features(url: str) -> dict[str, int]:
    """Extract deterministic lexical features from a URL."""
    normalized = normalize_url(url)
    parsed = urlparse(normalized)

    return {
        "url_length": len(normalized),
        "num_dots": normalized.count("."),
        "has_https": int(parsed.scheme.lower() == "https"),
        "has_ip_address": has_ip_address(normalized),
        "has_at_symbol": int("@" in normalized),
        "has_hyphen": int("-" in _hostname(normalized)),
        "num_subdomains": count_subdomains(normalized),
        "suspicious_keyword_count": count_suspicious_keywords(normalized),
    }


def extract_features_frame(urls: Iterable[str]) -> pd.DataFrame:
    """Build a feature dataframe with stable column order for model inference."""
    rows = [extract_features(url) for url in urls]
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS).replace([np.inf, -np.inf], 0).fillna(0)
