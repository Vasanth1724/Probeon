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


def _public_dns(monkeypatch):
    import socket
    monkeypatch.setattr(url_security.socket, "getaddrinfo",
                        lambda h, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))])


def test_reported_url_is_never_contacted(monkeypatch):
    _public_dns(monkeypatch)
    def boom(*a, **k): raise AssertionError("must not contact a reported site")
    monkeypatch.setattr(analyzer, "get_whois_info", boom)
    monkeypatch.setattr(analyzer, "get_ssl_info", boom)
    monkeypatch.setattr(analyzer, "feed_lookup", lambda url, allow_host_match=True: {"type": "exact_url", "source": "OpenPhish"})
    r = analyzer.analyze_website("https://reported-site.example/login")
    assert r["final_decision"] == "Likely Phishing" and r["trust_report"]["trust_score"] == 0


def test_unreported_url_is_still_checked(monkeypatch):
    _public_dns(monkeypatch)
    calls = []
    monkeypatch.setattr(analyzer, "get_whois_info", lambda u: calls.append("whois") or {"domain_age_days": 10, "registrar": "X"})
    monkeypatch.setattr(analyzer, "get_ssl_info", lambda u, ip=None: calls.append("ssl") or {"ssl_valid": True, "expired": False, "status": "valid"})
    monkeypatch.setattr(analyzer, "feed_lookup", lambda url, allow_host_match=True: None)
    analyzer.analyze_website("https://some-new-site.example")
    assert sorted(calls) == ["ssl", "whois"]
