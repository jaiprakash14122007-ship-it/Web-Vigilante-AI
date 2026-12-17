"""API integration tests for WEB-VIGILANTE AI FastAPI backend."""

from fastapi.testclient import TestClient

from backend.main import app


def test_health_endpoint():
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["model_loaded"] is True
        assert body["service"] == "WEB-VIGILANTE AI"


def test_model_info_endpoint():
    with TestClient(app) as client:
        resp = client.get("/model-info")
        assert resp.status_code == 200
        body = resp.json()
        assert body["algorithm"] == "RandomForestClassifier (scikit-learn)"
        assert body["num_features"] == 26
        assert isinstance(body["limitations"], list)
        assert len(body["limitations"]) >= 3


def test_analyze_safe_url():
    with TestClient(app) as client:
        resp = client.post("/analyze", json={"url": "https://github.com/scikit-learn/scikit-learn"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["classification"] == "SAFE"
        assert 0 <= body["risk_score"] < 40
        assert 50 <= body["confidence"] <= 100
        assert body["domain"] == "github.com"
        assert isinstance(body["reasons"], list) and len(body["reasons"]) >= 1
        assert body["recommendation"]


def test_analyze_malicious_url():
    with TestClient(app) as client:
        resp = client.post(
            "/analyze",
            json={"url": "https://paypal-security-verify.xyz/login/account/confirm"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["classification"] in ("SUSPICIOUS", "MALICIOUS")
        assert body["risk_score"] >= 40
        assert body["domain"] == "paypal-security-verify.xyz"
        assert len(body["reasons"]) >= 2


def test_analyze_rejects_invalid_scheme():
    with TestClient(app) as client:
        resp = client.post("/analyze", json={"url": "javascript:alert(1)"})
        assert resp.status_code == 422
        body = resp.json()
        assert body["error"] == "invalid_url"


def test_analyze_rejects_empty_url():
    with TestClient(app) as client:
        resp = client.post("/analyze", json={"url": "   "})
        assert resp.status_code == 422


def test_cors_restricts_arbitrary_origins():
    with TestClient(app) as client:
        # Arbitrary external origin should not receive Allow-Origin
        resp_bad = client.options(
            "/analyze",
            headers={
                "Origin": "https://evil-site.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert "access-control-allow-origin" not in resp_bad.headers

        # Chrome extension origin should be allowed
        ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
        resp_ok = client.options(
            "/analyze",
            headers={
                "Origin": ext_origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert resp_ok.headers.get("access-control-allow-origin") == ext_origin
