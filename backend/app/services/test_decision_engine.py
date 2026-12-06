from app.services.decision_engine import generate_trust_report

LEGIT = {"prediction": "Legitimate", "confidence": 99.0}
PHISH = {"prediction": "Phishing", "confidence": 99.0}
SSL_OK = {"ssl_valid": True, "expired": False, "status": "valid"}
SSL_BAD = {"ssl_valid": False, "expired": True, "status": "invalid"}


def check(name, result, expected):
    got = result["final_decision"]
    print(f"{'PASS' if got == expected else 'FAIL'}  {name}: {got} (expected {expected}), score={result['trust_score']}")


check("both unavailable",
      generate_trust_report(LEGIT, {"error": "timeout"}, {"error": "timeout"}),
      "Insufficient Data")

check("legit, old domain, valid SSL",
      generate_trust_report(LEGIT, SSL_OK, {"domain_age_days": 1500, "registrar": "X"}),
      "Likely Legitimate")

check("young domain + phishing + bad SSL",
      generate_trust_report(PHISH, SSL_BAD, {"domain_age_days": 10, "registrar": None}),
      "Likely Phishing")

check("ML phishing, valid SSL, WHOIS unavailable (account.amazon.jobs case)",
      generate_trust_report(PHISH, SSL_OK, {"domain_age_days": None, "registrar": None, "status": "unavailable"}),
      "Needs Review")

check("ML phishing but Tranco top site (chatgpt.com / wikipedia case)",
      generate_trust_report(PHISH, SSL_OK, {"domain_age_days": 1464, "registrar": "MarkMonitor"}, tranco_rank=500),
      "Needs Review")

check("ML legit but nothing strong to confirm it",
      generate_trust_report(LEGIT, SSL_OK, {"domain_age_days": None, "registrar": None}),
      "Needs Review")

check("ML legit + Tranco + valid SSL",
      generate_trust_report(LEGIT, SSL_OK, {"domain_age_days": None, "registrar": None}, tranco_rank=50),
      "Likely Legitimate")