import math
import re
from collections import Counter
from urllib.parse import urlparse

import tldextract


def normalize_url(url: str) -> str:
    """Canonical form: https, no www, no trailing slash, no fragment."""
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = p.path.rstrip("/")
    query = f"?{p.query}" if p.query else ""
    if ":" in host:                      # IPv6 literal: the brackets must stay in a URL
        host = f"[{host}]"
    return f"https://{host}{path}{query}"


def get_host(url: str) -> str:
    """Normalized hostname only (used for the ML model and for de-duplication)."""
    return urlparse(normalize_url(url)).hostname or ""


SUSPICIOUS_WORDS = [
    "login", "verify", "secure", "account", "bank",
    "update", "signin", "paypal", "confirm", "password",
]

COMMON_TLDS = {"com", "org", "net", "edu", "gov"}


def _entropy(s: str) -> float:
    """Shannon entropy: random-looking names score higher."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def extract_features(url: str) -> dict:
    """
    HOST-ONLY features for the ML model.
    The path and query are deliberately ignored, because the training dataset
    has a path shortcut (legitimate = bare homepage, phishing = has a path).
    """
    host = get_host(url)
    if not host:
        raise ValueError("URL has no hostname")

    ext = tldextract.extract(host)
    subdomain = ext.subdomain
    name = ext.domain
    suffix = ext.suffix

    tokens = [t for t in re.split(r"[^a-z0-9]+", host) if t]
    host_digits = sum(c.isdigit() for c in host)
    name_digits = sum(c.isdigit() for c in name)

    return {
        # Host structure
        "host_length": len(host),
        "num_hyphens": host.count("-"),
        "num_digits": host_digits,
        "digit_ratio": host_digits / max(len(host), 1),
        "special_char_count": sum(not c.isalnum() for c in host),
        "longest_token_length": max((len(t) for t in tokens), default=0),
        "num_tokens": len(tokens),

        # Subdomain / domain / TLD
        "domain_name_length": len(name),
        "domain_hyphens": name.count("-"),
        "domain_digits": name_digits,
        "domain_digit_ratio": name_digits / max(len(name), 1),
        "domain_entropy": _entropy(name),
        "tld_length": len(suffix),
        "is_common_tld": int(suffix in COMMON_TLDS),

        # Host oddities
        "has_ip_address": int(bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))),
        "has_punycode": int("xn--" in host),

        # Suspicious words inside the host only
        "suspicious_word_count": sum(w in host for w in SUSPICIOUS_WORDS),
        "contains_login": int("login" in host),
        "contains_verify": int("verify" in host),
        "contains_secure": int("secure" in host),
        "contains_account": int("account" in host),
        "contains_bank": int("bank" in host),
        "contains_update": int("update" in host),
        "contains_signin": int("signin" in host),
        "contains_paypal": int("paypal" in host),
        "contains_confirm": int("confirm" in host),
        "contains_password": int("password" in host),
    }


def extract_path_signals(url: str) -> dict:
    """
    Path/query signals for RULE-BASED use in the Decision Engine.
    NOT fed to the ML model.
    """
    p = urlparse(normalize_url(url))
    path = p.path.lower()
    query = p.query.lower()
    text = path + "?" + query

    return {
        "path_length": len(p.path),
        "query_length": len(p.query),
        "num_slashes": p.path.count("/"),
        "has_at_symbol": int("@" in url),
        "path_suspicious_words": [w for w in SUSPICIOUS_WORDS if w in text],
        "has_executable_extension": int(
            bool(re.search(r"\.(exe|scr|zip|apk|bat|msi)(\?|$)", path))
        ),
    }