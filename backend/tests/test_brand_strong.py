from app.services import brand_check, tranco_service
from app.services.decision_engine import generate_trust_report

LEGIT = {"prediction": "Legitimate", "confidence": 90.0}
SSL_OK = {"ssl_valid": True, "expired": False, "status": "valid"}
OLD = {"domain_age_days": 5000, "registrar": "X"}


def setup_function():
    tranco_service._TOP.clear()
    tranco_service._TOP.update({"paypal.com": 50, "amazon.com": 10, "github.com": 33, "google.com": 1})
    brand_check._ready = False


def verdict(url):
    imp = brand_check.find_impersonation(url)
    return generate_trust_report(LEGIT, SSL_OK, OLD, None, {}, imp)["final_decision"], imp


def test_brand_domain_inside_subdomain_is_always_phishing_even_if_old():
    d, imp = verdict("https://paypal.com.evil-example.xyz/login")
    assert d == "Likely Phishing" and imp["strong"]
    assert verdict("https://mail-google-com.evil-example.xyz")[0] == "Likely Phishing"


def test_company_hosting_its_own_github_server_is_not_called_phishing():
    d, _ = verdict("https://github.acme-example.com/")        # brand word only, not github.com
    assert d != "Likely Phishing"


def test_cyrillic_lookalike_is_phishing():
    d, imp = verdict("https://\u0440\u0430ypal.com/login")      # Cyrillic p and a
    assert d == "Likely Phishing" and imp["type"] == "homograph"


def test_punycode_form_of_the_same_lookalike():
    puny = "\u0440\u0430ypal".encode("idna").decode()           # xn--...
    assert puny.startswith("xn--")
    d, imp = verdict(f"https://{puny}.com/login")
    assert d == "Likely Phishing" and imp["type"] == "homograph"


def test_normal_non_latin_site_not_flagged():
    assert brand_check.find_impersonation("https://\u4e2d\u6587.example.cn/") is None
