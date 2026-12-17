"""Training pipeline for the Web-Vigilante AI Random Forest URL classifier."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from backend.feature_extraction import FEATURE_NAMES, extract_features

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
DEFAULT_PRIMARY_DATASET = PROJECT_ROOT / "dataset" / "urls.csv"
DEFAULT_STARTER_DATASET = PROJECT_ROOT / "dataset" / "sample_urls.csv"
DEFAULT_MODEL_OUTPUT = BASE_DIR / "models" / "url_rf_model.joblib"
DEFAULT_METRICS_OUTPUT = BASE_DIR / "models" / "model_metrics.json"

URL_COL_CANDIDATES = ("url", "URL", "domain", "link")
LABEL_COL_CANDIDATES = ("label", "Label", "type", "status", "class", "target", "is_phishing")

BENIGN_LABELS = {"0", "benign", "legitimate", "safe", "good", "clean", "normal", "false"}
MALICIOUS_LABELS = {
    "1",
    "phishing",
    "malicious",
    "malware",
    "defacement",
    "bad",
    "spam",
    "suspicious",
    "true",
}


def resolve_dataset_path(explicit_path: str | None) -> Path:
    """Resolve the dataset CSV path, falling back to dataset/sample_urls.csv if urls.csv is absent."""
    if explicit_path:
        path = Path(explicit_path)
        if not path.is_absolute():
            path = (PROJECT_ROOT / path).resolve()
        if not path.exists():
            raise FileNotFoundError(f"Dataset file not found: {path}")
        return path

    if DEFAULT_PRIMARY_DATASET.exists():
        return DEFAULT_PRIMARY_DATASET

    if DEFAULT_STARTER_DATASET.exists():
        return DEFAULT_STARTER_DATASET

    raise FileNotFoundError(
        "No dataset found. Supply a labeled CSV at 'dataset/urls.csv' or pass '--dataset <path>'. "
        "See 'dataset/README.md' for required columns."
    )


def _detect_columns(df: pd.DataFrame) -> Tuple[str, str]:
    url_col = next((col for col in URL_COL_CANDIDATES if col in df.columns), None)
    label_col = next((col for col in LABEL_COL_CANDIDATES if col in df.columns), None)

    if url_col is None or label_col is None:
        raise ValueError(
            f"Dataset must contain recognizable URL and label columns. Found columns: {list(df.columns)}"
        )
    return url_col, label_col


def _normalize_label(raw_label: object) -> int | None:
    text = str(raw_label).strip().lower()
    if text in BENIGN_LABELS:
        return 0
    if text in MALICIOUS_LABELS:
        return 1
    try:
        numeric = int(float(text))
        if numeric in (0, 1):
            return numeric
    except ValueError:
        pass
    return None


def load_and_prepare_dataset(dataset_path: Path) -> Tuple[np.ndarray, np.ndarray, Dict[str, int]]:
    """Load CSV, normalize labels, deduplicate URLs before splitting, and extract features."""
    df = pd.read_csv(dataset_path)
    url_col, label_col = _detect_columns(df)

    df = df[[url_col, label_col]].dropna()
    df[url_col] = df[url_col].astype(str).str.strip()
    df = df[df[url_col] != ""]

    # Deduplicate exact URLs before train-test split to avoid data leakage.
    initial_rows = len(df)
    df = df.drop_duplicates(subset=[url_col], keep="first")

    features_list: List[List[float]] = []
    labels_list: List[int] = []
    skipped = 0

    for raw_url, raw_label in zip(df[url_col], df[label_col]):
        label = _normalize_label(raw_label)
        if label is None:
            skipped += 1
            continue
        try:
            vec = extract_features(raw_url)
        except ValueError:
            skipped += 1
            continue
        features_list.append(vec)
        labels_list.append(label)

    if not features_list:
        raise ValueError("No valid URLs remained after validation and feature extraction.")

    X = np.asarray(features_list, dtype=np.float64)
    y = np.asarray(labels_list, dtype=np.int64)

    stats = {
        "raw_rows": int(initial_rows),
        "deduplicated_rows": int(len(df)),
        "valid_samples": int(len(y)),
        "skipped_samples": int(skipped),
        "benign_count": int(np.sum(y == 0)),
        "malicious_count": int(np.sum(y == 1)),
    }
    return X, y, stats


def train_and_evaluate(
    dataset_path: Path,
    model_output: Path = DEFAULT_MODEL_OUTPUT,
    metrics_output: Path = DEFAULT_METRICS_OUTPUT,
    test_size: float = 0.2,
    random_state: int = 42,
) -> Dict[str, object]:
    """Train Random Forest classifier with stratified split, evaluate, and persist."""
    X, y, dataset_stats = load_and_prepare_dataset(dataset_path)

    unique_classes = np.unique(y)
    if len(unique_classes) < 2:
        raise ValueError("Dataset must contain both benign (0) and malicious (1) classes.")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    classifier = RandomForestClassifier(
        n_estimators=200,
        max_depth=16,
        min_samples_split=2,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    classifier.fit(X_train, y_train)

    y_pred = classifier.predict(X_test)
    y_prob = classifier.predict_proba(X_test)[:, 1]

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    report_str = classification_report(
        y_test,
        y_pred,
        target_names=["SAFE (0)", "MALICIOUS (1)"],
        digits=4,
    )

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "confusion_matrix": cm.tolist(),
        "test_samples": int(len(y_test)),
        "train_samples": int(len(y_train)),
    }

    importances = sorted(
        zip(FEATURE_NAMES, classifier.feature_importances_),
        key=lambda item: item[1],
        reverse=True,
    )
    top_features = [
        {"feature": name, "importance": round(float(score), 4)}
        for name, score in importances[:10]
    ]

    trained_at = datetime.now(timezone.utc).isoformat()
    try:
        rel_dataset = str(dataset_path.relative_to(PROJECT_ROOT))
    except ValueError:
        rel_dataset = dataset_path.name

    metadata = {
        "trained_at_utc": trained_at,
        "dataset_file": rel_dataset,
        "is_starter_dataset": dataset_path.name == "sample_urls.csv",
        "dataset_stats": dataset_stats,
        "evaluation_metrics": metrics,
        "top_features": top_features,
        "hyperparameters": {
            "n_estimators": 200,
            "max_depth": 16,
            "min_samples_leaf": 2,
            "class_weight": "balanced",
            "random_state": random_state,
        },
    }

    model_output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": classifier,
            "feature_names": list(FEATURE_NAMES),
            "metadata": metadata,
        },
        model_output,
        compress=3,
    )

    metrics_output.parent.mkdir(parents=True, exist_ok=True)
    metrics_output.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print("=" * 64)
    print("WEB-VIGILANTE AI — Random Forest Training Summary")
    print("=" * 64)
    print(f"Dataset          : {rel_dataset}")
    print(f"Valid Samples    : {dataset_stats['valid_samples']} "
          f"(Benign={dataset_stats['benign_count']}, Malicious={dataset_stats['malicious_count']})")
    print(f"Train / Test     : {metrics['train_samples']} / {metrics['test_samples']} (stratified)")
    print(f"Accuracy         : {metrics['accuracy']:.4f}")
    print(f"Precision        : {metrics['precision']:.4f}")
    print(f"Recall           : {metrics['recall']:.4f}")
    print(f"F1-Score         : {metrics['f1_score']:.4f}")
    print(f"ROC-AUC          : {metrics['roc_auc']:.4f}")
    print(f"Confusion Matrix : {metrics['confusion_matrix']}")
    print("\nClassification Report:\n")
    print(report_str)
    print(f"Saved model to   : {model_output}")
    print(f"Saved metrics to : {metrics_output}")
    if metadata["is_starter_dataset"]:
        print(
            "\nNOTE: Trained on the starter dataset (dataset/sample_urls.csv). "
            "For full production benchmarking, supply a large labeled dataset at dataset/urls.csv."
        )

    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train Web-Vigilante AI Random Forest model.")
    parser.add_argument(
        "--dataset",
        type=str,
        default=None,
        help="Path to labeled CSV dataset (defaults to dataset/urls.csv, then dataset/sample_urls.csv).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=str(DEFAULT_MODEL_OUTPUT),
        help="Output path for serialized joblib model.",
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.2,
        help="Fraction of dataset reserved for stratified test evaluation.",
    )
    args = parser.parse_args()

    dataset_path = resolve_dataset_path(args.dataset)
    train_and_evaluate(
        dataset_path=dataset_path,
        model_output=Path(args.output),
        test_size=args.test_size,
    )


if __name__ == "__main__":
    main()
