import pytest

from app.services import feed_check
from app.services.decision_engine import generate_trust_report

FAKE_FEED = "https://www.evil-site.xyz/login/verify?id=1\nhttp://docs.example.com/phish\n"


@pytest.fixture(autouse=True)
def feed(tmp_path, monkeypatch):
    monkeypatch.setattr(feed_check, "HASH_FILE", str(tmp_path / "feed.hashes"))
    monkeypatch.setattr(feed_check, "_fetch", lambda: FAKE_FEED)
    feed_check._state.update({"hashes": frozenset(), "init": False, "refreshing": False})
    monkeypatch.delenv("PROBEON_DISABLE_FEED", raising=False)
    feed_check._download()                      # synchronous, builds the hash file


def test_no_url_text_is_stored_on_disk():
    content = open(feed_check.HASH_FILE).read()
    assert "evil-site" not in content and "http" not in content and "example.com" not in content


def test_exact_match_ignores_scheme_www_and_query():
    assert feed_check.lookup("http://evil-site.xyz/login/verify")["type"] == "exact_url"


def test_host_match_other_page():
    assert feed_check.lookup("https://evil-site.xyz/other")["type"] == "host"


def test_host_match_can_be_switched_off_for_popular_domains():
    assert feed_check.lookup("https://docs.example.com/normal", allow_host_match=False) is None
    assert feed_check.lookup("https://docs.example.com/phish", allow_host_match=False)["type"] == "exact_url"


def test_not_listed():
    assert feed_check.lookup("https://github.com") is None


def test_disable_switch(monkeypatch):
    monkeypatch.setenv("PROBEON_DISABLE_FEED", "1")
    assert feed_check.lookup("https://evil-site.xyz/login/verify") is None


def test_failed_download_keeps_old_data(monkeypatch):
    def boom(): raise OSError("offline")
    monkeypatch.setattr(feed_check, "_fetch", boom)
    feed_check._download()
    feed_check._state["init"] = False
    assert feed_check.lookup("http://evil-site.xyz/login/verify") is not None


def test_feed_match_forces_likely_phishing():
    r = generate_trust_report({"prediction": "Legitimate", "confidence": 99},
                              {"ssl_valid": True, "expired": False, "status": "valid"},
                              {"domain_age_days": 5000, "registrar": "X"},
                              tranco_rank=100, feed_match={"type": "exact_url", "source": "OpenPhish"})
    assert r["final_decision"] == "Likely Phishing" and r["trust_score"] == 0
