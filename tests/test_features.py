"""Unit tests for URL validation and feature extraction."""

import pytest

from backend.feature_extraction import (
    FEATURE_NAMES,
    extract_features,
    extract_features_with_reasons,
    validate_and_normalize_url,
)


def test_feature_vector_length_matches_schema():
    vec = extract_features("https://www.google.com/search?q=security")
    assert len(vec) == len(FEATURE_NAMES)
    assert all(isinstance(v, float) for v in vec)


def test_safe_url_features():
    res = extract_features_with_reasons("https://docs.python.org/3/library/urllib.parse.html")
    assert res.domain == "docs.python.org"
    assert res.features["is_https"] == 1.0
    assert res.features["has_ip_address"] == 0.0
    assert res.features["is_shortener"] == 0.0
    assert res.features["has_suspicious_tld"] == 0.0
    assert res.features["brand_impersonation_hint"] == 0.0


def test_ip_and_suspicious_keywords_detected():
    res = extract_features_with_reasons("http://192.168.1.10/paypal/login/verify/account")
    assert res.features["has_ip_address"] == 1.0
    assert res.features["is_https"] == 0.0
    assert res.features["suspicious_keyword_count"] >= 3.0
    assert any("IP address" in reason for reason in res.reasons)
    assert any("Unencrypted HTTP" in reason for reason in res.reasons)


def test_brand_impersonation_and_suspicious_tld():
    res = extract_features_with_reasons("https://paypal-security-verify.xyz/login/account")
    assert res.features["brand_impersonation_hint"] == 1.0
    assert res.features["has_suspicious_tld"] == 1.0
    assert res.features["domain_hyphens"] == 2.0
    assert any("brand" in reason.lower() for reason in res.reasons)


def test_url_shortener_and_at_symbol():
    short_res = extract_features_with_reasons("https://bit.ly/3xPhishVerify")
    assert short_res.features["is_shortener"] == 1.0

    at_res = extract_features_with_reasons("https://accounts.google.com@evil-phish.xyz/login")
    assert at_res.features["has_at_symbol"] == 1.0


def test_https_does_not_suppress_malicious_indicators():
    res = extract_features_with_reasons(
        "https://login.verify.account.security.update-portal.xyz/auth"
    )
    assert res.features["is_https"] == 1.0
    assert res.features["num_subdomains"] >= 3.0
    assert res.features["has_suspicious_tld"] == 1.0
    assert len(res.reasons) >= 3


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "javascript:alert(1)",
        "chrome://settings",
        "file:///C:/Windows/System32",
        "data:text/html,<script>alert(1)</script>",
        "https://example.com/\ninjected",
    ],
)
def test_invalid_urls_rejected(bad_url: str):
    with pytest.raises(ValueError):
        validate_and_normalize_url(bad_url)
