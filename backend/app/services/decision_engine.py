def generate_trust_report(
    ml_result,
    ssl_result,
    whois_result,
    tranco_rank=None,
    path_signals=None,
    impersonation=None,
    shared_hosting=None,
    feed_match=None,
):
    """
    Combines the evidence. The ML model is a WEAK signal (host-only, trained on a
    biased dataset), so it can never decide the verdict alone.
    """
    score = 50
    reasons = []
    unverified = []
    path_signals = path_signals or {}

    # -------------------------------------
    # 1. ML (weak signal: +/-10 only)
    # -------------------------------------
    prediction = ml_result.get("prediction")
    confidence = ml_result.get("confidence", 0)
    ml_phishing = prediction == "Phishing"

    if prediction == "Legitimate":
        score += 10
        reasons.append(
            f"ML model: hostname looks legitimate ({confidence:.2f}% model confidence, weak signal)."
        )
    elif ml_phishing:
        score -= 10
        reasons.append(
            f"ML model: hostname looks like phishing ({confidence:.2f}% model confidence, weak signal)."
        )
    else:
        reasons.append("ML prediction unavailable.")

    # -------------------------------------
    # 2. Popularity (Tranco top 100k)
    # -------------------------------------
    ranked = tranco_rank is not None
    if ranked:
        if tranco_rank <= 10000:
            score += 30
        else:
            score += 20
        reasons.append(f"Domain is in the Tranco top 100k (rank {tranco_rank}).")

    # -------------------------------------
    # 3. SSL (supporting evidence only)
    # -------------------------------------
    ssl_checked = (
        bool(ssl_result)
        and "error" not in ssl_result
        and ssl_result.get("status") != "not_applicable"
        and ssl_result.get("ssl_valid") is not None
    )

    if ssl_checked:
        if ssl_result.get("ssl_valid") is True:
            score += 10
            reasons.append("Valid SSL certificate (supporting evidence only, not proof of legitimacy).")
        elif ssl_result.get("expired") is True:
            score -= 15
            reasons.append("SSL certificate has expired.")
        else:
            score -= 10
            reasons.append("SSL certificate is invalid.")
    else:
        unverified.append("ssl")
        reasons.append("SSL could not be verified. No score adjustment.")

    # -------------------------------------
    # 4. WHOIS / RDAP
    # -------------------------------------
    whois_ok = bool(whois_result) and "error" not in whois_result
    age = whois_result.get("domain_age_days") if whois_ok else None
    registrar = whois_result.get("registrar") if whois_ok else None
    whois_checked = age is not None or registrar is not None

    old_domain = age is not None and age >= 365
    ssl_ok_valid = ssl_checked and ssl_result.get("ssl_valid") is True
    young_domain = age is not None and age < 30

    if age is None:
        unverified.append("domain_age")
        reasons.append("Domain age could not be verified. No score adjustment.")
    elif age < 30:
        score -= 25
        reasons.append("Domain is less than 30 days old.")
    elif age < 365:
        score -= 10
        reasons.append("Domain is less than one year old.")
    elif age >= 730:
        score += 15
        reasons.append(f"Domain is {age} days old.")
    else:
        score += 5
        reasons.append(f"Domain is {age} days old.")

    if registrar:
        reasons.append(f"Registrar: {str(registrar).rstrip('.')}.")

    # -------------------------------------
    # 5. Path / query rules (skipped for established sites)
    # -------------------------------------
    if not ranked and not old_domain:
        words = path_signals.get("path_suspicious_words") or []
        if words:
            score -= 5
            reasons.append(f"URL path contains suspicious words: {', '.join(words)}.")
        if path_signals.get("has_executable_extension"):
            score -= 15
            reasons.append("URL points to an executable or archive file.")

    # -------------------------------------
    # 5b. Brand impersonation (only ever set for non-ranked domains)
    # -------------------------------------
    impersonating = bool(impersonation) and not ranked
    if impersonating:
        weak = impersonation["type"] == "brand_in_path"
        score -= 10 if weak else 35
        reasons.append(f"Possible impersonation of {impersonation['brand']}: {impersonation['detail']}.")

    if shared_hosting:
        if shared_hosting.get("heuristic"):
            reasons.append(
                f"The subdomain '{shared_hosting['site']}' looks machine-generated on {shared_hosting['platform']}. "
                "Reputation of the main domain does not describe this page."
            )
        else:
            reasons.append(
                f"Hosted on a free/shared platform ({shared_hosting['platform']}). Domain age, registrar and "
                "certificate belong to the platform, not to this site."
            )
        if shared_hosting["suspicious_words"]:
            score -= 25
            reasons.append("Site name contains suspicious words: "
                           + ", ".join(shared_hosting["suspicious_words"]) + ".")

    if feed_match:
        score = 0
        what = "this exact URL" if feed_match["type"] == "exact_url" else "this host"
        reasons.append(f"Reported as phishing in the {feed_match['source']} feed ({what}).")

    score = max(0, min(score, 100))

    # -------------------------------------
    # 6. Decision
    # -------------------------------------
    strong_positive = ranked or old_domain
    has_evidence = ssl_checked or whois_checked or ranked

    if feed_match:
        final_decision, risk_level = "Likely Phishing", "High"

    elif not has_evidence:
        final_decision, risk_level = "Insufficient Data", "Unknown"
        score = None
        if ml_phishing:
            reasons.append("ML flagged the hostname, but no other evidence could be checked.")

    elif young_domain and (ml_phishing or score < 40):
        final_decision, risk_level = "Likely Phishing", "High"

    elif impersonating and impersonation["type"] != "brand_in_path":
        if impersonation.get("strong") or age is None or age < 365 or ml_phishing:
            final_decision, risk_level = "Likely Phishing", "High"
        else:
            final_decision, risk_level = "Needs Review", "Medium"

    elif shared_hosting:
        if shared_hosting["suspicious_words"]:
            final_decision, risk_level = "Likely Phishing", "High"
        else:
            final_decision, risk_level = "Needs Review", "Medium"

    elif ranked and ssl_ok_valid and not young_domain and (old_domain or age is None):
        # Established, popular, old domain with a valid certificate. The host-only ML
        # model is known to misjudge subdomains (account.amazon.jobs), so it does not
        # override this evidence.
        final_decision, risk_level = "Likely Legitimate", "Low"
        if ml_phishing:
            reasons.append("ML model disagreed, but it only reads the hostname and is outweighed "
                           "by popularity, domain age and a valid certificate.")

    elif ml_phishing:
        if strong_positive:
            final_decision, risk_level = "Needs Review", "Medium"
            reasons.append(
                "Conflicting evidence: ML flagged the hostname, but the domain is established."
            )
        elif score < 40:
            final_decision, risk_level = "Likely Phishing", "High"
        else:
            final_decision, risk_level = "Needs Review", "Medium"

    else:  # ML says legitimate or is unavailable
        if score >= 70 and ranked:
            final_decision, risk_level = "Likely Legitimate", "Low"
        elif score < 35:
            final_decision, risk_level = "Likely Phishing", "High"
        else:
            final_decision, risk_level = "Needs Review", "Medium"

    return {
        "trust_score": score,
        "risk_level": risk_level,
        "final_decision": final_decision,
        "unverified_checks": unverified,
        "score_note": "A high score means no risk indicators were found, not that the site is safe.",
        "reasons": reasons,
    }