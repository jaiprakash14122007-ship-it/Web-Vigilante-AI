# WEB-VIGILANTE AI
### *A Guardian for the Web*

An AI-powered universal browser security overlay that automatically analyzes visited URLs in real time using a **FastAPI** backend and a **scikit-learn Random Forest** classifier—without copying or pasting links.

---

## Features Implemented

- **Floating Security Overlay (`extension/content.js`)**: Lightweight, Shadow-DOM-isolated, top-right draggable overlay with `SAFE` (green), `SUSPICIOUS` (amber), `MALICIOUS` (red pulse), and `OFFLINE` (backend disconnected) states.
- **Interactive Controls & Expanded Panel**: Drag anywhere in viewport, minimize to a compact status pill, expand to inspect risk score (`0–100`), model confidence, extracted URL features, detected indicators, recommended action, and rescan.
- **Automatic Browser Monitoring (`extension/background.js`)**: Tracks normal navigation, reloads, tab switches, new tabs, and SPA route changes with caching and debouncing, while excluding internal browser pages (`chrome://`, `about:`, `edge://`).
- **Popup Dashboard & Settings (`popup.html`, `settings.html`)**: Protection toggle, current site summary, domain-only privacy-safe scan history, live backend health check, and toggleable warning animations.
- **Machine Learning Engine (`backend/feature_extraction.py`, `train.py`, `evaluate.py`, `model.py`)**: 26 consistent lexical/structural URL features, stratified train-test evaluation, Joblib persistence, and probability-based risk scoring.
- **FastAPI REST API (`backend/main.py`)**: `POST /analyze`, `GET /health`, and `GET /model-info` with URL sanitization, sliding-window rate limiting, restricted extension/localhost CORS, and privacy-preserving logging.

---

## Quick Start (Windows PowerShell)

```powershell
cd "web-vigilante-ai"

# 1. Install dependencies (if not already installed)
pip install -r backend/requirements.txt

# 2. Train & evaluate the Random Forest model
python -m backend.train
python -m backend.evaluate

# 3. Start the FastAPI backend
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Load the Chrome/Edge/Brave/Opera extension from `web-vigilante-ai/extension` via `chrome://extensions/` → **Developer mode** → **Load unpacked**.

See [docs/installation.md](docs/installation.md) for Firefox setup, [docs/architecture.md](docs/architecture.md) for system design, and [docs/limitations.md](docs/limitations.md) for documented limitations.

---

## Running Tests

```powershell
python -m pytest -v
```
