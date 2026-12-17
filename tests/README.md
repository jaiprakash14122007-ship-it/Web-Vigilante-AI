# Tests — WEB-VIGILANTE AI

## Automated Python & API Tests

Run all unit and FastAPI integration tests from the `web-vigilante-ai/` project root:

```powershell
python -m pytest -v
```

### What Is Tested
- `tests/test_features.py`: Feature vector schema alignment, safe vs. phishing lexical indicators, IP address/brand impersonation/shortener/`@` symbol detection, HTTPS non-bias verification, and invalid/non-HTTP(S) URL rejection.
- `tests/test_api.py`: `/health`, `/model-info`, `/analyze` (benign and phishing URLs), input validation error payloads, and CORS restriction to browser extension / localhost origins.

## Browser Extension Verification

1. Start the backend (`uvicorn backend.main:app --host 127.0.0.1 --port 8000`).
2. Load `extension/` unpacked in Chrome/Edge (`chrome://extensions` -> Developer Mode -> Load unpacked).
3. Verify the floating overlay renders in the top-right corner on normal webpages, updates on navigation/SPA changes, supports drag/minimize/expand/hide, and displays `Backend Disconnected` (never false `SAFE`) when the server is stopped.
