from app.services import tranco_service, brand_check
from app.services.decision_engine import generate_trust_report

PHISH = {"prediction": "Phishing", "confidence": 99.0}
LEGIT = {"prediction": "Legitimate", "confidence": 90.0}
SSL_OK = {"ssl_valid": True, "expired": False, "status": "valid"}
OLD = {"domain_age_days": 5000, "registrar": "MarkMonitor"}
NEW = {"domain_age_days": 5, "registrar": "X"}
UNK = {"domain_age_days": None, "registrar": None}


def setup_module():
    tranco_service._TOP.clear()
    tranco_service._TOP.update({"paypal.com": 50, "amazon.com": 10, "amazon.jobs": 8231,
                                "google.com": 1, "microsoft.com": 5, "wikipedia.org": 12, "weebly.com": 900})
    brand_check._ready = False


def verdict(url, ml, ssl, whois):
    rank = tranco_service.get_rank(url)
    imp = None if rank else brand_check.find_impersonation(url)
    return generate_trust_report(ml, ssl, whois, rank, {}, imp)["final_decision"]


def test_amazon_jobs_subdomain_is_legit_even_if_ml_says_phishing():
    assert verdict("https://account.amazon.jobs/en-US/applicant", PHISH, SSL_OK, OLD) == "Likely Legitimate"

def test_wikipedia_deep_path_legit():
    assert verdict("https://en.wikipedia.org/wiki/Phishing", PHISH, SSL_OK, OLD) == "Likely Legitimate"

def test_brand_as_subdomain_is_phishing():
    assert verdict("https://paypal.com.account-verify.xyz/login", LEGIT, SSL_OK, UNK) == "Likely Phishing"

def test_brand_in_domain_is_phishing():
    assert verdict("https://secure-paypal-login.xyz", LEGIT, SSL_OK, NEW) == "Likely Phishing"

def test_typosquat_is_phishing():
    assert verdict("https://paypa1.com", LEGIT, SSL_OK, UNK) == "Likely Phishing"
    assert verdict("https://arnazon.com", LEGIT, SSL_OK, UNK) == "Likely Phishing"

def test_user_content_host_does_not_inherit_rank():
    assert tranco_service.get_rank("https://evil.github.io") is None

def test_real_brand_never_flagged():
    assert brand_check.find_impersonation("https://paypal.com") is None or tranco_service.get_rank("https://paypal.com")

def test_young_domain_still_phishing():
    assert verdict("https://random-new-site.xyz", PHISH, SSL_OK, NEW) == "Likely Phishing"


# ---- v3: shared hosting and unranked old domains ----
from app.services.shared_hosting import check_shared_hosting


def verdict3(url, ml, ssl, whois):
    shared = check_shared_hosting(url)
    rank = None if shared else tranco_service.get_rank(url)
    imp = None if rank else brand_check.find_impersonation(url)
    if shared:
        whois = {"domain_age_days": None, "registrar": None}
    return generate_trust_report(ml, ssl, whois, rank, {}, imp, shared)["final_decision"]


def test_weebly_phishing_site_not_legit():
    assert verdict3("http://xfinity-account-access.weebly.com/", LEGIT, SSL_OK, OLD) == "Likely Phishing"

def test_harmless_weebly_blog_needs_review_not_legit():
    assert verdict3("https://my-garden-diary.weebly.com/", LEGIT, SSL_OK, OLD) == "Needs Review"

def test_unranked_old_domain_with_valid_ssl_is_not_called_legit():
    assert verdict3("https://bdlrp.com/page/docs", LEGIT, SSL_OK, OLD) == "Needs Review"

def test_ranked_site_with_whois_unavailable_still_legit():
    assert verdict3("https://en.wikipedia.org/wiki/X", PHISH, SSL_OK, UNK) == "Likely Legitimate"

def test_platform_root_is_not_treated_as_shared():
    assert check_shared_hosting("https://weebly.com") is None


def test_wordpress_and_google_sites_detected_as_shared():
    assert check_shared_hosting("https://paypal-help.wordpress.com")["platform"] == "wordpress.com"
    assert check_shared_hosting("https://sites.google.com/view/login-help")["platform"] == "sites.google.com"
    assert check_shared_hosting("https://www.google.com") is None
    assert check_shared_hosting("https://wordpress.com") is None


def test_craftum_site_not_legit():
    tranco_service._TOP["craftum.io"] = 5000
    assert verdict3("https://go6739.craftum.io/", LEGIT, SSL_OK, OLD) != "Likely Legitimate"

def test_numeric_subdomain_on_unlisted_platform_not_legit():
    tranco_service._TOP["somebuilder.io"] = 7000
    assert verdict3("https://site48213.somebuilder.io/", LEGIT, SSL_OK, OLD) != "Likely Legitimate"

def test_normal_subdomains_unaffected():
    assert check_shared_hosting("https://account.amazon.jobs/x") is None
    assert check_shared_hosting("https://us04web.zoom.us") is None      # only 2 digits
    assert check_shared_hosting("https://www.amazon.com") is None
