# Installation Guide (Windows) — WEB-VIGILANTE AI

## Prerequisites

- **Python 3.10+** (verified on Python 3.14)
- **Chromium Browser** (Google Chrome, Microsoft Edge, Brave, or Opera) or **Mozilla Firefox 109+**

## 1. Set Up Python Backend

Open PowerShell inside `web-vigilante-ai/`:

```powershell
# Optional: create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r backend/requirements.txt
```

## 2. Train the Random Forest Model

By default, `backend/train.py` loads `dataset/urls.csv` if present, or falls back to the included starter dataset `dataset/sample_urls.csv`:

```powershell
python -m backend.train
```

To evaluate the trained model:

```powershell
python -m backend.evaluate
```

To train on a full public dataset (e.g., Kaggle Malicious URLs or PhiUSIIL), place the CSV at `dataset/urls.csv` and run `python -m backend.train`.

## 3. Start the FastAPI Server

```powershell
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Verify the API is online by opening `http://127.0.0.1:8000/health` in a browser or running:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

## 4. Load the Extension in Chromium (Chrome / Edge / Brave / Opera)

1. Open `chrome://extensions/` (or `edge://extensions/`, `brave://extensions/`, `opera://extensions/`).
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked**.
4. Select the `web-vigilante-ai/extension` folder.
5. Open any normal website (e.g. `https://www.wikipedia.org`). The floating **WEB-VIGILANTE AI** overlay appears automatically in the top-right corner.

## 5. Load the Extension in Mozilla Firefox

Firefox uses `background.scripts` instead of `service_worker` for MV3 event pages. A Firefox-ready manifest is provided at `extension/manifest.firefox.json`:

1. Copy `extension/manifest.firefox.json` over `extension/manifest.json` inside a separate build folder (e.g. `dist/firefox/`):
   ```powershell
   Copy-Item -Recurse extension dist\firefox -Force
   Copy-Item extension\manifest.firefox.json dist\firefox\manifest.json -Force
   ```
2. Open `about:debugging#/runtime/this-firefox` in Firefox.
3. Click **Load Temporary Add-on...** and select `dist/firefox/manifest.json`.
