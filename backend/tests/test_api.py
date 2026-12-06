import sys
import types

import numpy as np
import pytest

# Stand-in for the trained model so the API tests don't need the .pkl files.
class _Model:
    def predict(self, X): return np.array([1])
    def predict_proba(self, X): return np.array([[0.2, 0.8]])

stub = types.ModuleType("app.ml.model_loader")
stub.model = _Model()
stub.feature_columns = ["host_length"]
sys.modules["app.ml.model_loader"] = stub

from fastapi.testclient import TestClient  # noqa: E402
from app import main  # noqa: E402
from app.services import analyzer  # noqa: E402

client = TestClient(main.app)


@pytest.fixture(autouse=True)
def reset_limiter():
    main.limiter.reset()


@pytest.mark.parametrize("url", ["http://localhost", "http://127.0.0.1", "http://169.254.169.254/latest/meta-data/",
                                 "http://10.0.0.1", "ftp://example.com", "file:///etc/passwd"])
def test_unsafe_urls_return_400_and_no_lookup(url, monkeypatch):
    def boom(*a, **k): raise AssertionError("network lookup must not run")
    monkeypatch.setattr(analyzer, "get_whois_info", boom)
    monkeypatch.setattr(analyzer, "get_ssl_info", boom)
    r = client.post("/analyze", json={"url": url})
    assert r.status_code == 400
    assert r.json()["detail"]["error"] in ("blocked_address", "unsupported_scheme")


def test_oversized_body_rejected_422():
    assert client.post("/analyze", json={"url": "a" * 5000}).status_code == 422


def test_rate_limit():
    codes = [client.post("/analyze", json={"url": "http://127.0.0.1"}).status_code for _ in range(70)]
    assert codes[0] == 400      # unsafe URL is rejected
    assert 429 in codes         # and the rate limit eventually kicks in
