"""ML model loading and probability-based URL risk scoring."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

from backend.feature_extraction import (
    FEATURE_NAMES,
    ExtractedURLFeatures,
    extract_features_with_reasons,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_MODEL_PATH = BASE_DIR / "models" / "url_rf_model.joblib"

RISK_THRESHOLD_SUSPICIOUS = 40
RISK_THRESHOLD_MALICIOUS = 70


@dataclass(frozen=True)
class PredictionResult:
    """Structured security analysis returned by the ML model."""

    url: str
    domain: str
    classification: str
    risk_score: int
    confidence: int
    malicious_probability: float
    reasons: List[str]
    suspicious_features: Dict[str, Any]
    recommendation: str


class URLSecurityModel:
    """Loads the serialized Random Forest classifier and evaluates URLs."""

    def __init__(self, model_path: Path | str = DEFAULT_MODEL_PATH) -> None:
        self.model_path = Path(model_path)
        self.classifier = None
        self.feature_names: List[str] = list(FEATURE_NAMES)
        self.metadata: Dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        """Load serialized Random Forest bundle from disk."""
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Trained model not found at '{self.model_path}'. "
                "Run 'python -m backend.train' to train and save the model."
            )

        bundle = joblib.load(self.model_path)
        if isinstance(bundle, dict) and "model" in bundle:
            self.classifier = bundle["model"]
            self.feature_names = list(bundle.get("feature_names", FEATURE_NAMES))
            self.metadata = dict(bundle.get("metadata", {}))
        else:
            self.classifier = bundle
            self.feature_names = list(FEATURE_NAMES)
            self.metadata = {}

        if self.feature_names != FEATURE_NAMES:
            raise ValueError(
                "Loaded model feature schema does not match current feature_extraction.FEATURE_NAMES. "
                "Retrain the model using 'python -m backend.train'."
            )

    @property
    def is_loaded(self) -> bool:
        return self.classifier is not None

    def predict(self, raw_url: str) -> PredictionResult:
        """Extract features from raw_url and return probability-based classification."""
        if not self.is_loaded:
            raise RuntimeError("Model is not loaded.")

        extracted: ExtractedURLFeatures = extract_features_with_reasons(raw_url)
        vector = np.array([extracted.to_vector()], dtype=np.float64)

        probabilities = self.classifier.predict_proba(vector)[0]
        classes = list(getattr(self.classifier, "classes_", [0, 1]))
        malicious_idx = classes.index(1) if 1 in classes else -1
        malicious_prob = float(probabilities[malicious_idx])
        safe_prob = float(1.0 - malicious_prob)

        risk_score = int(round(malicious_prob * 100))
        risk_score = max(0, min(100, risk_score))

        # Confidence reflects distance from decision uncertainty (50% = uncertain, 100% = decisive)
        confidence = int(round(max(malicious_prob, safe_prob) * 100))
        confidence = max(50, min(100, confidence))

        if risk_score >= RISK_THRESHOLD_MALICIOUS:
            classification = "MALICIOUS"
            recommendation = (
                "High-risk URL patterns detected. Do not enter passwords, payment details, "
                "or personal information unless you independently verify this website."
            )
        elif risk_score >= RISK_THRESHOLD_SUSPICIOUS:
            classification = "SUSPICIOUS"
            recommendation = (
                "Avoid entering sensitive information until the website is independently verified."
            )
        else:
            classification = "SAFE"
            if extracted.features.get("is_https", 1.0) == 0.0:
                recommendation = (
                    "Low URL-structure risk, though the site uses unencrypted HTTP. "
                    "Avoid transmitting sensitive data."
                )
            else:
                recommendation = "Normal browsing precautions are recommended."

        reasons = list(extracted.reasons)
        if not reasons:
            if classification == "SAFE":
                reasons = ["No major suspicious URL patterns detected"]
            else:
                reasons = [
                    "URL feature combination resembles patterns observed in malicious training samples"
                ]

        suspicious_features = {
            "url_length": int(extracted.features["url_length"]),
            "domain_length": int(extracted.features["domain_length"]),
            "num_subdomains": int(extracted.features["num_subdomains"]),
            "domain_hyphens": int(extracted.features["domain_hyphens"]),
            "suspicious_keyword_count": int(extracted.features["suspicious_keyword_count"]),
            "has_ip_address": bool(extracted.features["has_ip_address"]),
            "is_https": bool(extracted.features["is_https"]),
            "is_shortener": bool(extracted.features["is_shortener"]),
            "has_suspicious_tld": bool(extracted.features["has_suspicious_tld"]),
            "brand_impersonation_hint": bool(extracted.features["brand_impersonation_hint"]),
            "domain_entropy": round(float(extracted.features["domain_entropy"]), 3),
        }

        return PredictionResult(
            url=extracted.normalized_url,
            domain=extracted.domain,
            classification=classification,
            risk_score=risk_score,
            confidence=confidence,
            malicious_probability=round(malicious_prob, 4),
            reasons=reasons,
            suspicious_features=suspicious_features,
            recommendation=recommendation,
        )

    def get_info(self) -> Dict[str, Any]:
        """Return model metadata, feature list, and documented limitations."""
        return {
            "model_name": "Web-Vigilante Random Forest URL Classifier",
            "algorithm": "RandomForestClassifier (scikit-learn)",
            "model_path": str(self.model_path.name),
            "num_features": len(self.feature_names),
            "feature_names": list(self.feature_names),
            "thresholds": {
                "safe": f"risk_score < {RISK_THRESHOLD_SUSPICIOUS}",
                "suspicious": f"{RISK_THRESHOLD_SUSPICIOUS} <= risk_score < {RISK_THRESHOLD_MALICIOUS}",
                "malicious": f"risk_score >= {RISK_THRESHOLD_MALICIOUS}",
            },
            "training_metadata": self.metadata,
            "limitations": [
                "Analysis relies solely on lexical and structural URL features; page DOM content, SSL certificate chains, and WHOIS age are not inspected.",
                "HTTPS presence does not guarantee safety; phishing domains frequently use valid HTTPS certificates.",
                "Shortened URLs obscure their destination and cannot be resolved server-side without fetching external targets.",
                "Model generalization depends on the size and diversity of the supplied training dataset.",
            ],
        }


def load_model(model_path: Optional[Path | str] = None) -> URLSecurityModel:
    """Factory helper to load the default or specified model."""
    return URLSecurityModel(model_path or DEFAULT_MODEL_PATH)
