# Architecture — WEB-VIGILANTE AI

## System Overview

WEB-VIGILANTE AI uses a decoupled client-server architecture separating lightweight browser navigation monitoring from Python ML inference:

```
┌──────────────────────────────────────────────────────────────────────┐
│                         Browser Extension                            │
│  ┌───────────────────────┐     ┌──────────────────────────────────┐  │
│  │  background.js (MV3)  │────▶│  content.js + Shadow DOM Overlay │  │
│  │  - webNavigation      │     │  - SAFE / SUSPICIOUS / MALICIOUS │  │
│  │  - tabs listeners     │     │  - Draggable, Minimize, Expand   │  │
│  │  - Cache + Debounce   │     │  - Offline error state           │  │
│  │  - Domain history     │     └──────────────────────────────────┘  │
│  └──────────┬────────────┘                                           │
│             │  POST /analyze  { "url": "..." }                       │
└─────────────┼────────────────────────────────────────────────────────┘
              ▼
┌──────────────────────────────────────────────────────────────────────┐
│                    FastAPI Backend (backend/main.py)                 │
│  - Pydantic URL sanitization & validation                            │
│  - Per-IP sliding-window rate limiter                                │
│  - CORS restricted to extension & localhost origins                  │
│  - Privacy-preserving domain-only logging                            │
└─────────────┬────────────────────────────────────────────────────────┘
              ▼
┌──────────────────────────────────────────────────────────────────────┐
│               ML Pipeline (model.py + feature_extraction.py)         │
│  - 26 lexical & structural URL features                              │
│  - RandomForestClassifier (scikit-learn, joblib-serialized)          │
│  - Probability-based Risk Score (0–100) + Confidence + Reasons       │
└──────────────────────────────────────────────────────────────────────┘
```

## Key Design Decisions

1. **Shadow DOM Isolation (`extension/content.js`)**: All overlay styles and DOM nodes live inside an open Shadow Root attached to `#web-vigilante-overlay-host` (`width: 0; height: 0; pointer-events: none`), ensuring zero CSS leakage and zero interference with host webpage clicks.
2. **Shared Feature Schema (`backend/feature_extraction.py`)**: Both `backend/train.py` and `backend/model.py` import `FEATURE_NAMES` and `extract_features_with_reasons` from the same module, eliminating training-serving skew.
3. **Privacy-First Storage**: Persistent history in `browser.storage.local` records only `domain`, `classification`, `risk_score`, `confidence`, and `timestamp`—discarding URL paths and query parameters.
4. **Honest Offline Fallback**: If the FastAPI backend is stopped or unreachable, `background.js` never fabricates a `SAFE` response; it displays `Backend Disconnected` so users are never misled.
