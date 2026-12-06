from app.services import brand_check, tranco_service
from app.services.shared_hosting import check_shared_hosting
from app.services.decision_engine import generate_trust_report

LEGIT = {"prediction": "Legitimate", "confidence": 90.0}
SSL_OK = {"ssl_valid": True, "expired": False, "status": "valid"}


def setup_function():
    tranco_service._TOP.clear()
    tranco_service._TOP.update({"onrender.com": 1500, "paypal.com": 50, "github.io": 800})
    brand_check._ready = False


def test_platform_name_inside_own_site_name_is_not_impersonation():
    # the exact false alarm from the user's own server
    assert brand_check.find_impersonation("https://https-probeon-onrender-com.onrender.com/docs") is None


def test_other_brands_on_a_platform_are_still_caught():
    imp = brand_check.find_impersonation("https://paypal-login.onrender.com/")
    assert imp and imp["brand"] == "paypal.com"


def test_own_api_site_is_only_be_careful_not_phishing():
    url = "https://https-probeon-onrender-com.onrender.com/docs"
    shared = check_shared_hosting(url)
    assert shared and shared["platform"] == "onrender.com"
    r = generate_trust_report(LEGIT, SSL_OK, {"domain_age_days": None, "registrar": None},
                              None, {}, brand_check.find_impersonation(url), shared)
    assert r["final_decision"] == "Needs Review"
