"""URL validation, normalization, feature extraction, and indicator explanation."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Tuple
from urllib.parse import urlparse

# Deterministic feature order shared across training, evaluation, and inference.
FEATURE_NAMES: List[str] = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "num_dots",
    "domain_dots",
    "num_hyphens",
    "domain_hyphens",
    "num_special_chars",
    "num_digits_in_url",
    "domain_digit_ratio",
    "domain_entropy",
    "has_ip_address",
    "is_https",
    "num_subdomains",
    "suspicious_keyword_count",
    "is_shortener",
    "has_at_symbol",
    "has_punycode",
    "has_suspicious_tld",
    "brand_impersonation_hint",
    "num_path_segments",
    "has_double_slash_in_path",
    "has_risky_extension",
    "num_encoded_chars",
    "has_non_standard_port",
]

SUSPICIOUS_KEYWORDS: Tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "banking",
    "wallet",
    "password",
    "credential",
    "suspend",
    "suspended",
    "locked",
    "urgent",
    "webscr",
    "auth",
    "authenticate",
    "recover",
    "recovery",
    "billing",
    "invoice",
    "support",
    "helpdesk",
    "token",
    "unlock",
    "validate",
    "claim",
    "bonus",
    "prize",
    "kyc",
    "otp",
)

PROTECTED_BRAND_TOKENS: Tuple[str, ...] = (
    "paypal",
    "apple",
    "appleid",
    "microsoft",
    "office365",
    "outlook",
    "google",
    "gmail",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "coinbase",
    "binance",
    "metamask",
    "dropbox",
    "adobe",
    "linkedin",
    "steam",
    "fedex",
    "dhl",
    "ups",
    "irs",
)

URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "v.gd",
        "bl.ink",
        "soo.gd",
        "bit.do",
        "lnkd.in",
    }
)

SUSPICIOUS_TLDS = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "click",
        "loan",
        "work",
        "zip",
        "mov",
        "cam",
        "icu",
        "buzz",
        "rest",
        "fit",
        "gq",
        "monster",
        "quest",
        "cfd",
        "sbs",
    }
)

RISKY_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jar",
    ".apk",
    ".dmg",
    ".iso",
    ".msi",
    ".dll",
    ".hta",
)

MULTI_PART_PUBLIC_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "co.in",
        "net.in",
        "org.in",
        "ac.in",
        "edu.in",
        "gov.in",
        "com.br",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.za",
        "com.sg",
        "com.cn",
    }
)

SPECIAL_CHARS_SET = frozenset("@?=&%_~!$*+,;")
PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
IPV4_HEX_OR_INT_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d{8,10})$")


@dataclass(frozen=True)
class ExtractedURLFeatures:
    """Container for numeric feature values, domain metadata, and human-readable reasons."""

    normalized_url: str
    domain: str
    features: Dict[str, float]
    reasons: List[str]

    def to_vector(self) -> List[float]:
        """Return feature values ordered strictly by FEATURE_NAMES."""
        return [float(self.features[name]) for name in FEATURE_NAMES]


def validate_and_normalize_url(raw_url: str) -> str:
    """Validate and normalize an incoming URL string for analysis.

    Rejects empty strings, whitespace-only input, excessive lengths, or non-HTTP(S) schemes.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    if len(cleaned) > 2048:
        raise ValueError("URL exceeds maximum allowed length of 2048 characters.")

    if any(ch in cleaned for ch in ("\r", "\n", "\t", "\x00")):
        raise ValueError("URL contains invalid control characters.")

    # Reject explicit non-web schemes such as javascript:, data:, file:, chrome:, about:
    if "://" in cleaned:
        scheme = cleaned.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are supported.")
        candidate = cleaned
    elif ":" in cleaned.split("/", 1)[0] and not re.match(r"^[a-zA-Z0-9.-]+:\d+$", cleaned.split("/", 1)[0]):
        scheme_prefix = cleaned.split(":", 1)[0].lower()
        raise ValueError(f"Unsupported URL scheme '{scheme_prefix}'. Only http and https are supported.")
    else:
        candidate = f"http://{cleaned}"

    parsed = urlparse(candidate)
    if not parsed.hostname:
        raise ValueError("URL does not contain a valid hostname.")

    return candidate


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _is_ip_hostname(hostname: str) -> bool:
    if not hostname:
        return False
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(IPV4_HEX_OR_INT_RE.match(host))


def _split_domain_parts(hostname: str) -> Tuple[str, str, int]:
    """Return (registrable_domain, tld, subdomain_count)."""
    if not hostname or _is_ip_hostname(hostname):
        return hostname, "", 0

    labels = [lbl for lbl in hostname.lower().split(".") if lbl]
    if len(labels) < 2:
        return hostname.lower(), "", 0

    last_two = f"{labels[-2]}.{labels[-1]}"
    if last_two in MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        registrable = f"{labels[-3]}.{last_two}"
        subdomains = max(0, len(labels) - 3)
        tld = labels[-1]
    else:
        registrable = last_two
        subdomains = max(0, len(labels) - 2)
        tld = labels[-1]

    # Treat a single leading 'www' as standard rather than suspicious subdomain depth
    if subdomains == 1 and labels[0] == "www":
        subdomains = 0

    return registrable, tld, subdomains


def _detect_brand_impersonation(hostname: str, registrable_domain: str, is_ip: bool) -> int:
    if not hostname or is_ip:
        return 0
    reg_root = registrable_domain.split(".", 1)[0] if registrable_domain else ""
    host_lower = hostname.lower()

    for brand in PROTECTED_BRAND_TOKENS:
        if brand in host_lower:
            # Legitimate if registrable root equals brand (e.g. paypal.com -> paypal)
            if reg_root == brand:
                continue
            # Also allow official country/product suffixes like microsoftonline, googleusercontent?
            # If brand appears with hyphens or inside a subdomain of an unrelated domain, flag it.
            if f"{brand}-" in reg_root or f"-{brand}" in reg_root or brand not in reg_root:
                return 1
            if reg_root != brand and len(reg_root) > len(brand) + 2:
                return 1
    return 0


def extract_features_with_reasons(raw_url: str) -> ExtractedURLFeatures:
    """Extract numeric URL features and deterministic explanatory indicators."""
    normalized = validate_and_normalize_url(raw_url)
    parsed = urlparse(normalized)

    hostname = (parsed.hostname or "").lower().strip(".")
    scheme = parsed.scheme.lower()
    path = parsed.path or ""
    query = parsed.query or ""
    netloc = parsed.netloc or ""

    is_ip = _is_ip_hostname(hostname)
    registrable_domain, tld, num_subdomains = _split_domain_parts(hostname)

    url_lower = normalized.lower()
    url_without_scheme = normalized.split("://", 1)[1] if "://" in normalized else normalized

    url_length = len(normalized)
    domain_length = len(hostname)
    path_length = len(path)
    query_length = len(query)

    num_dots = normalized.count(".")
    domain_dots = hostname.count(".")
    num_hyphens = normalized.count("-")
    domain_hyphens = hostname.count("-")
    num_special_chars = sum(1 for ch in url_without_scheme if ch in SPECIAL_CHARS_SET)
    num_digits_in_url = sum(1 for ch in url_without_scheme if ch.isdigit())

    domain_digits = sum(1 for ch in hostname if ch.isdigit())
    domain_digit_ratio = round(domain_digits / domain_length, 4) if domain_length > 0 else 0.0

    # Entropy computed on domain labels excluding dots for cleaner signal
    domain_entropy = _shannon_entropy(hostname.replace(".", ""))

    has_ip_address = 1 if is_ip else 0
    is_https = 1 if scheme == "https" else 0

    # Count distinct suspicious keyword matches across domain, path, and query
    suspicious_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    suspicious_keyword_count = len(suspicious_hits)

    is_shortener = 1 if (hostname in URL_SHORTENERS or registrable_domain in URL_SHORTENERS) else 0
    has_at_symbol = 1 if "@" in netloc or "@" in url_without_scheme else 0
    has_punycode = 1 if "xn--" in hostname else 0
    has_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    brand_impersonation_hint = _detect_brand_impersonation(hostname, registrable_domain, is_ip)

    path_segments = [seg for seg in path.split("/") if seg]
    num_path_segments = len(path_segments)
    has_double_slash_in_path = 1 if "//" in path else 0
    has_risky_extension = 1 if any(path.lower().endswith(ext) for ext in RISKY_EXTENSIONS) else 0
    num_encoded_chars = len(PERCENT_ENCODING_RE.findall(normalized))

    try:
        port = parsed.port
    except ValueError:
        port = None
    has_non_standard_port = 1 if (port is not None and port not in (80, 443)) else 0

    features: Dict[str, float] = {
        "url_length": float(url_length),
        "domain_length": float(domain_length),
        "path_length": float(path_length),
        "query_length": float(query_length),
        "num_dots": float(num_dots),
        "domain_dots": float(domain_dots),
        "num_hyphens": float(num_hyphens),
        "domain_hyphens": float(domain_hyphens),
        "num_special_chars": float(num_special_chars),
        "num_digits_in_url": float(num_digits_in_url),
        "domain_digit_ratio": float(domain_digit_ratio),
        "domain_entropy": float(domain_entropy),
        "has_ip_address": float(has_ip_address),
        "is_https": float(is_https),
        "num_subdomains": float(num_subdomains),
        "suspicious_keyword_count": float(suspicious_keyword_count),
        "is_shortener": float(is_shortener),
        "has_at_symbol": float(has_at_symbol),
        "has_punycode": float(has_punycode),
        "has_suspicious_tld": float(has_suspicious_tld),
        "brand_impersonation_hint": float(brand_impersonation_hint),
        "num_path_segments": float(num_path_segments),
        "has_double_slash_in_path": float(has_double_slash_in_path),
        "has_risky_extension": float(has_risky_extension),
        "num_encoded_chars": float(num_encoded_chars),
        "has_non_standard_port": float(has_non_standard_port),
    }

    reasons: List[str] = []
    if has_ip_address:
        reasons.append("Direct IP address used instead of a registered domain name")
    if brand_impersonation_hint:
        reasons.append("Domain structure mimics a known brand in a non-official host pattern")
    if has_at_symbol:
        reasons.append("URL contains an '@' symbol which can obscure the true destination host")
    if has_punycode:
        reasons.append("Internationalized punycode ('xn--') domain detected; verify against homograph spoofing")
    if is_shortener:
        reasons.append("URL shortener hides the final destination address")
    if num_subdomains >= 2:
        reasons.append(f"Excessive subdomain depth ({num_subdomains} subdomains)")
    if suspicious_keyword_count >= 2:
        sample_kws = ", ".join(suspicious_hits[:4])
        reasons.append(f"Multiple sensitive or credential-related keywords detected ({sample_kws})")
    elif suspicious_keyword_count == 1 and (domain_hyphens >= 2 or has_suspicious_tld or not is_https):
        reasons.append(f"Sensitive keyword '{suspicious_hits[0]}' paired with elevated URL risk signals")
    if domain_hyphens >= 2:
        reasons.append(f"Unusual number of hyphens in domain ({domain_hyphens})")
    if has_suspicious_tld:
        reasons.append(f"High-abuse top-level domain (.{tld}) detected")
    if url_length > 90:
        reasons.append(f"Unusually long URL ({url_length} characters)")
    if domain_digit_ratio >= 0.25:
        reasons.append("High proportion of numeric digits in domain name")
    if has_double_slash_in_path:
        reasons.append("Unexpected '//' redirect pattern inside URL path")
    if has_risky_extension:
        reasons.append("URL points to an executable or potentially hazardous file extension")
    if num_encoded_chars >= 3:
        reasons.append(f"Heavy percent-encoding ({num_encoded_chars} encoded sequences) in URL")
    if has_non_standard_port:
        reasons.append(f"Non-standard network port ({port}) specified in URL")
    if not is_https:
        reasons.append("Unencrypted HTTP connection (HTTPS not used)")

    return ExtractedURLFeatures(
        normalized_url=normalized,
        domain=hostname,
        features=features,
        reasons=reasons,
    )


def extract_features(raw_url: str) -> List[float]:
    """Convenience wrapper returning the ordered numeric feature vector."""
    return extract_features_with_reasons(raw_url).to_vector()
