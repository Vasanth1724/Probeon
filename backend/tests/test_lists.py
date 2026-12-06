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

from fastapi.testclient import TestClient  # noqa: E402
from app import main  # noqa: E402
from app.services import feed_check  # noqa: E402
from tools.build_local_lists import parse_private_suffixes  # noqa: E402


def test_feed_endpoint_returns_hashes(monkeypatch):
    monkeypatch.setenv("PROBEON_DISABLE_FEED", "1")
    feed_check._state.update({"hashes": frozenset({"abc", "def"}), "init": True})
    r = TestClient(main.app).get("/lists/feed")
    assert r.status_code == 200 and r.json()["hashes"] == ["abc", "def"]


def test_psl_private_section_parsing():
    text = "// x\ncom\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n*.compute.amazonaws.com\n!www.x.y\n// c\nblogspot.com\n// ===END PRIVATE DOMAINS===\nlast.example\n"
    assert parse_private_suffixes(text) == ["blogspot.com", "compute.amazonaws.com", "github.io"]


def test_hash_vector_for_extension():
    # The extension's JavaScript must produce this exact value (see local.test.js).
    assert feed_check._h("u", "evil-site.xyz/login/verify") == \
        "787ffc74fa7d94b86a7c440795a663eb74666f29b999d4f3ed4771659bfccd90"
