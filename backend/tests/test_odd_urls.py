import socket
import sys
import types

import numpy as np
import pytest


class _Model:
    def predict(self, X): return np.array([1])
    def predict_proba(self, X): return np.array([[0.2, 0.8]])


if "app.ml.model_loader" not in sys.modules:
    stub = types.ModuleType("app.ml.model_loader")
    stub.model, stub.feature_columns = _Model(), ["host_length"]
    sys.modules["app.ml.model_loader"] = stub

from app.core import url_security  # noqa: E402
from app.services import analyzer  # noqa: E402

URLS = [
 "github.com", "GITHUB.COM", "HTTPS://GitHub.com/A/B", "https://www.github.com", "https://WWW.GITHUB.COM./x",
 "https://github.com:443/x", "https://github.com:8080/x", "https://github.com:99999/x", "https://github.com:abc/",
 "https://a.b.c.d.e.f.g.h.i.j.github.com/x", "https://" + "a"*63 + ".github.com", "https://" + ".".join(["a"*50]*5) + ".com",
 "https://github.com/" + "x"*1500, "https://github.com/?" + "q=1&"*300, "https://github.com/#frag", "https://github.com/?#",
 "https://github.com//", "https://github.com/a/../../b", "https://github.com/%", "https://github.com/%zz", "https://github.com/%00",
 "https://github.com/\u2713", "https://b\u00fccher.example/x", "https://\u0440\u0430ypal.com/login", "https://xn--pypal-4ve.com",
 "https://xn--", "https://\U0001F600.com", "https://\u202egithub.com", "https://git\u200bhub.com",
 "http://user:pass@github.com/", "http://github.com@evil.example/", "https://@github.com", "https://:@github.com",
 "https://github.com\\@evil.example", "https://[::1]/", "https://[2001:db8::1]/x", "https://[::ffff:93.184.216.34]/", "https://[bad",
 "http://1.2.3.4/login", "http://93.184.216.34/login.php", "http://0x5d.0xb8.0xd8.0x22/", "http://1572395042/", "http://999.1.1.1/",
 "https://-bad-.com", "https://a..b.com", "https://.com", "https://com", "https://a_b.example.com", "https://exa mple.com",
 "https://github.com\nHost: evil", "https://github.com\t/x", "https://https://github.com", "https:github.com", "https:///github.com",
 "//github.com/x", "https://", "http://", "https://?x", "", "   ", "github", "javascript:alert(1)", "data:text/html,hi", "file:///etc/passwd",
 "ftp://github.com", "mailto:a@b.com", "view-source:https://github.com", "about:blank", "chrome://extensions", "https://localhost/",
 "https://paypal.com.evil-example.xyz/login", "https://paypal-login.evil-example.xyz", "https://evil-example.xyz/paypal/login",
 "https://sub.weebly.com/", "https://go6739.craftum.io/", "https://x.github.io/", "https://sites.google.com/view/paypal-login",
 "https://example.co.uk/x", "https://www.bbc.co.uk/news", "https://foo.com.au/x", "https://\u4e2d\u6587.example.cn/\u8def\u5f84",
]


@pytest.fixture(autouse=True)
def fake_network(monkeypatch):
    monkeypatch.setenv("PROBEON_DISABLE_FEED", "1")
    monkeypatch.setattr(url_security.socket, "getaddrinfo",
                        lambda h, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr(analyzer, "get_whois_info", lambda u: {"domain": "x", "domain_age_days": 900, "registrar": "R", "status": "ok"})
    monkeypatch.setattr(analyzer, "get_ssl_info", lambda u, ip=None: {"ssl_valid": True, "expired": False, "status": "valid"})


@pytest.mark.parametrize("url", URLS)
def test_odd_url_never_crashes(url):
    """Every odd URL form must give a normal answer or a clean rejection, never an exception."""
    try:
        result = analyzer.analyze_website(url)
        assert result["final_decision"]
    except url_security.UrlRejected:
        pass
