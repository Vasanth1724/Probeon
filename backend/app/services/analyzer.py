import logging
from concurrent.futures import ThreadPoolExecutor, wait

import pandas as pd
import tldextract

from app.core.url_security import UrlRejected, validate_url
from app.ml.feature_extractor import extract_features, extract_path_signals
from app.ml.model_loader import model, feature_columns
from app.services.brand_check import find_impersonation
from app.services.cache import TTLCache
from app.services.decision_engine import generate_trust_report
from app.services.feed_check import lookup as feed_lookup
from app.services.shared_hosting import check_shared_hosting
from app.services.ssl_checker import get_ssl_info
from app.services.tranco_service import get_rank
from app.services.whois_service import get_whois_info

logger = logging.getLogger("probeon")

LOOKUP_TIMEOUT = 12  # seconds for WHOIS/RDAP and SSL together
_executor = ThreadPoolExecutor(max_workers=8)

# Registries rate-limit shared hosts, and these answers change slowly, so keep them a while.
# Only the domain name is a key; nothing about the visitor is stored.
_whois_cache = TTLCache(ttl=24 * 3600)
_ssl_cache = TTLCache(ttl=6 * 3600)
FAILURE_TTL = 5 * 60            # failed lookups are remembered briefly, so a bad host is not hammered


def _registered_domain(host: str) -> str:
    ext = tldextract.extract(host)
    return getattr(ext, "top_domain_under_public_suffix", None) or host


def _whois_cached(url: str, host: str):
    key = _registered_domain(host)
    hit = _whois_cache.get(key)
    if hit is not None:
        return hit
    try:
        result = get_whois_info(url)
    except Exception as e:
        result = {"error": f"WHOIS lookup failed ({type(e).__name__})."}
    failed = "error" in result or result.get("status") == "unavailable"
    _whois_cache.set(key, result, FAILURE_TTL if failed else None)
    return result


def _ssl_cached(url: str, ip: str, host: str):
    hit = _ssl_cache.get(host)
    if hit is not None:
        return hit
    try:
        result = get_ssl_info(url, ip)
    except Exception as e:
        result = {"error": f"SSL lookup failed ({type(e).__name__})."}
    _ssl_cache.set(host, result, FAILURE_TTL if "error" in result else None)
    return result


def _collect(future, name):
    """Result of a lookup, or {"error": ...} if it failed or timed out."""
    if not future.done():
        future.cancel()
        return {"error": f"{name} lookup timed out."}
    try:
        return future.result()
    except Exception as e:
        logger.info("%s lookup failed: %r", name, e)
        return {"error": f"{name} lookup failed ({type(e).__name__})."}


def analyze_website(url: str):
    # 0. Validate FIRST. Raises UrlRejected for anything unsafe.
    target = validate_url(url)

    # 1. Features (host-only for the model, path signals for rules)
    try:
        features = extract_features(target.url)
        path_signals = extract_path_signals(target.url)
    except ValueError:
        # A URL that passed validation but cannot be read the way the model needs.
        raise UrlRejected("invalid_url", "This URL could not be analyzed.")

    # 2. ML prediction
    X = pd.DataFrame([features])
    for col in X.select_dtypes(include="bool").columns:
        X[col] = X[col].astype(int)
    X = X.reindex(columns=feature_columns, fill_value=0).fillna(0)

    prediction = int(model.predict(X)[0])
    probability = model.predict_proba(X)[0]
    confidence = float(max(probability) * 100)
    prob_legitimate = float(probability[1] * 100)
    ml_prediction = "Legitimate" if prediction == 1 else "Phishing"
    ml_result = {"prediction": ml_prediction, "confidence": round(confidence, 2)}

    # 3. Offline checks first (no contact with the suspect site)
    shared = check_shared_hosting(target.url)
    # A site on a shared platform must not inherit the platform's popularity.
    tranco_rank = None if shared else get_rank(target.url)
    impersonation = None if tranco_rank else find_impersonation(target.url)
    feed_match = feed_lookup(target.url, allow_host_match=tranco_rank is None)

    # 4. Contact the site (WHOIS/RDAP + SSL) ONLY if it is not already reported.
    #    A reported URL is already a confirmed verdict, so we never touch its server.
    if feed_match:
        whois_result = {"status": "skipped", "domain_age_days": None, "registrar": None,
                        "note": "Not looked up: URL is already reported as phishing."}
        ssl_result = {"error": "Not contacted: URL is already reported as phishing."}
    else:
        whois_future = None if shared else _executor.submit(_whois_cached, target.url, target.hostname)
        ssl_future = None
        if target.resolves:
            # Always test port 443 on the host, even for http:// URLs.
            ssl_future = _executor.submit(
                _ssl_cached, f"https://{target.hostname}", target.ips[0], target.hostname
            )
        pending = [f for f in (whois_future, ssl_future) if f is not None]
        if pending:
            wait(pending, timeout=LOOKUP_TIMEOUT)

        if shared:
            whois_result = {"domain": shared["platform"], "status": "not_applicable",
                            "domain_age_days": None, "registrar": None,
                            "note": "Free/shared hosting platform: the platform's registration data "
                                    "does not describe this site."}
        else:
            whois_result = _collect(whois_future, "WHOIS")
        if ssl_future is not None:
            ssl_result = _collect(ssl_future, "SSL")
        else:
            ssl_result = {"error": "Domain does not resolve in DNS; SSL check skipped."}

    # 5. Decision engine
    trust_report = generate_trust_report(
        ml_result, ssl_result, whois_result, tranco_rank, path_signals,
        impersonation, shared, feed_match
    )

    trust_report["dns_resolves"] = target.resolves
    if not target.resolves:
        trust_report["reasons"].append(
            "Domain does not resolve in DNS. It may be unregistered, parked, or taken down."
        )

    return {
        "url": url,
        "analyzed_url": target.url,
        "dns_resolves": target.resolves,
        "uses_https": target.scheme == "https",
        "ml_prediction": ml_prediction,
        "ml_confidence": round(confidence, 2),
        "ml_probability_legitimate": round(prob_legitimate, 2),
        "final_decision": trust_report["final_decision"],
        "trust_report": trust_report,
        "tranco_rank": tranco_rank,
        "impersonation": impersonation,
        "shared_hosting": shared,
        "feed_match": feed_match,
        "ssl": ssl_result,
        "whois": whois_result,
        "path_signals": path_signals,
        "features": features,
    }
