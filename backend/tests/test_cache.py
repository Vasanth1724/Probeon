import socket
import sys
import types

import numpy as np

class _Model:
    def predict(self, X): return np.array([1])
    def predict_proba(self, X): return np.array([[0.2, 0.8]])

if "app.ml.model_loader" not in sys.modules:
    stub = types.ModuleType("app.ml.model_loader")
    stub.model, stub.feature_columns = _Model(), ["host_length"]
    sys.modules["app.ml.model_loader"] = stub

from app.core import url_security  # noqa: E402
from app.services import analyzer  # noqa: E402
from app.services import cache as cache_mod  # noqa: E402
from app.services.cache import TTLCache  # noqa: E402


def test_ttl_expiry(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(cache_mod.time, "monotonic", lambda: now[0])
    c = TTLCache(ttl=10)
    c.set("a", 1)
    assert c.get("a") == 1
    now[0] += 11
    assert c.get("a") is None


def test_size_limit_drops_oldest():
    c = TTLCache(ttl=100, max_items=2)
    c.set("a", 1); c.set("b", 2); c.set("c", 3)
    assert c.get("a") is None and c.get("c") == 3 and len(c) == 2


def _setup(monkeypatch, calls, whois_result, ssl_result):
    monkeypatch.setenv("PROBEON_DISABLE_FEED", "1")
    monkeypatch.setattr(url_security.socket, "getaddrinfo",
                        lambda h, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))])
    def whois(u): calls.append("whois"); return whois_result() if callable(whois_result) else whois_result
    def ssl_(u, ip=None): calls.append("ssl"); return ssl_result() if callable(ssl_result) else ssl_result
    monkeypatch.setattr(analyzer, "get_whois_info", whois)
    monkeypatch.setattr(analyzer, "get_ssl_info", ssl_)


GOOD_WHOIS = {"domain": "x", "domain_age_days": 900, "registrar": "R", "status": "ok"}
GOOD_SSL = {"ssl_valid": True, "expired": False, "status": "valid"}


def test_second_request_for_same_domain_uses_the_cache(monkeypatch):
    calls = []
    _setup(monkeypatch, calls, GOOD_WHOIS, GOOD_SSL)
    analyzer.analyze_website("https://cache-example.org/a")
    analyzer.analyze_website("https://cache-example.org/b")
    assert calls.count("whois") == 1 and calls.count("ssl") == 1


def test_whois_is_shared_across_subdomains_but_ssl_is_per_host(monkeypatch):
    calls = []
    _setup(monkeypatch, calls, GOOD_WHOIS, GOOD_SSL)
    analyzer.analyze_website("https://www.cache-example.org")
    analyzer.analyze_website("https://shop.cache-example.org")
    assert calls.count("whois") == 1 and calls.count("ssl") == 2


def test_failures_are_cached_only_briefly(monkeypatch):
    calls = []
    def boom(): raise OSError("registry down")
    _setup(monkeypatch, calls, boom, GOOD_SSL)
    analyzer.analyze_website("https://flaky-example.org")
    analyzer.analyze_website("https://flaky-example.org")
    assert calls.count("whois") == 1                           # not hammered within 5 minutes
    key = analyzer._registered_domain("flaky-example.org")
    assert "error" in analyzer._whois_cache.get(key)
