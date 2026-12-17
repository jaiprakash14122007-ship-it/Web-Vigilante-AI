"""Evaluation script for the trained Web-Vigilante AI Random Forest classifier."""

from __future__ import annotations

import argparse
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from backend.feature_extraction import FEATURE_NAMES
from backend.model import DEFAULT_MODEL_PATH, URLSecurityModel
from backend.train import load_and_prepare_dataset, resolve_dataset_path


def evaluate_model(model_path: Path, dataset_path: Path) -> None:
    """Evaluate a saved Random Forest model against a labeled CSV dataset."""
    security_model = URLSecurityModel(model_path=model_path)
    X, y, stats = load_and_prepare_dataset(dataset_path)

    y_pred = security_model.classifier.predict(X)
    y_prob = security_model.classifier.predict_proba(X)[:, 1]

    acc = accuracy_score(y, y_pred)
    prec = precision_score(y, y_pred, zero_division=0)
    rec = recall_score(y, y_pred, zero_division=0)
    f1 = f1_score(y, y_pred, zero_division=0)
    auc = roc_auc_score(y, y_prob) if len(set(y)) > 1 else None
    cm = confusion_matrix(y, y_pred, labels=[0, 1])

    print("=" * 64)
    print("WEB-VIGILANTE AI — Model Evaluation Report")
    print("=" * 64)
    print(f"Model Path       : {model_path}")
    print(f"Dataset Path     : {dataset_path}")
    print(f"Samples          : {stats['valid_samples']} "
          f"(Benign={stats['benign_count']}, Malicious={stats['malicious_count']})")
    print(f"Accuracy         : {acc:.4f}")
    print(f"Precision        : {prec:.4f}")
    print(f"Recall           : {rec:.4f}")
    print(f"F1-Score         : {f1:.4f}")
    if auc is not None:
        print(f"ROC-AUC          : {auc:.4f}")
    print(f"Confusion Matrix : {cm.tolist()}")
    print("\nClassification Report:\n")
    print(classification_report(y, y_pred, target_names=["SAFE (0)", "MALICIOUS (1)"], digits=4))

    importances = sorted(
        zip(FEATURE_NAMES, security_model.classifier.feature_importances_),
        key=lambda item: item[1],
        reverse=True,
    )
    print("Top 10 Most Important Features:")
    for name, score in importances[:10]:
        print(f"  - {name:<28} {score:.4f}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Web-Vigilante AI model.")
    parser.add_argument(
        "--model",
        type=str,
        default=str(DEFAULT_MODEL_PATH),
        help="Path to trained joblib model.",
    )
    parser.add_argument(
        "--dataset",
        type=str,
        default=None,
        help="Path to labeled CSV dataset.",
    )
    args = parser.parse_args()

    dataset_path = resolve_dataset_path(args.dataset)
    evaluate_model(Path(args.model), dataset_path)


if __name__ == "__main__":
    main()
