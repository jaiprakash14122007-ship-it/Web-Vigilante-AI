# Dataset Directory — WEB-VIGILANTE AI

## Overview

This directory holds the labeled URL dataset used to train and evaluate the Random Forest phishing/malicious URL classifier.

## Required Dataset Format

Supply a CSV file (default path: `dataset/urls.csv`) with at least two columns:

| Column  | Description |
|---------|-------------|
| `url`   | Full URL string (e.g., `https://www.example.com/login`) |
| `label` | Binary or string label: `0` / `benign` / `legitimate` / `safe` for safe URLs, and `1` / `phishing` / `malicious` / `malware` / `defacement` for malicious URLs |

Optional column names supported automatically by `backend/train.py`:
- URL column: `url`, `URL`, `domain`, `link`
- Label column: `label`, `Label`, `type`, `status`, `class`, `target`, `is_phishing`

## Recommended Public Datasets

For full production or academic evaluation, you can download and place any of the following standard datasets as `dataset/urls.csv`:

1. **Kaggle Malicious URLs Dataset** (651k+ URLs: benign, defacement, phishing, malware)
2. **PhiUSIIL Phishing URL Dataset** (UCI Machine Learning Repository)
3. **PhishTank + Tranco Top 1M** (combined verified phishing URLs + benign top domains)

## Training Commands

Train using the default dataset path (`dataset/urls.csv`), or specify a custom CSV path:

```powershell
python backend/train.py --dataset dataset/urls.csv
```

If you want to inspect feature extraction and run an end-to-end verification with the included curated starter dataset (`dataset/sample_urls.csv`, containing benign and phishing/malicious URLs for reproducible local testing without external downloads), run:

```powershell
python backend/train.py --dataset dataset/sample_urls.csv
```

> **Note on Honest Evaluation**: Never treat benchmark/starter dataset metrics as equivalent to large-scale wild internet generalization. Always evaluate on an independent held-out real-world dataset before claiming production accuracy.
