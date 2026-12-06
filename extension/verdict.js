// Combines the server's verdict with what the page itself shows.
// Page signals can only RAISE the risk, never lower it.
(function (root) {
  const ORDER = { "Likely Legitimate": 0, "Insufficient Data": 1, "Needs Review": 2, "Likely Phishing": 3 };
  const raise = (from, to) => (ORDER[to] > (ORDER[from] ?? 0) ? to : from);

  function combine(result, signals) {
    const extra = [];
    let decision = result.final_decision;
    if (!signals || result.trusted_by_user) return { decision, extra };

    const ranked = result.tranco_rank !== null && result.tranco_rank !== undefined;
    if (ranked) return { decision, extra };    // popular, long-established site: trust the server

    if (signals.hasPassword && signals.brandMismatch) {
      decision = raise(decision, "Likely Phishing");
      extra.push(`This page asks for a password and presents itself as "${signals.brand}", but the site is not ` +
                 `${signals.brandDomains.slice(0, 2).join(" / ")}.`);
    } else if (signals.hasPassword && signals.crossDomainForm) {
      decision = raise(decision, "Needs Review");
      extra.push("The password form on this page sends your data to a different website.");
    }
    if (signals.hasPassword && signals.insecurePassword) {
      decision = raise(decision, "Needs Review");
      extra.push("This page asks for a password over an unencrypted (http) connection.");
    }
    return { decision, extra };
  }

  // When the server gave no usable answer (API down, local address, rate limit) the page
  // checks still run on their own, starting from "no information".
  function effective(result) {
    if (result && !result.error) return result;
    return { final_decision: "Insufficient Data", tranco_rank: null, offline: true,
             server_error: result ? result.error : "no_result" };
  }

  const api = { combine, effective, ORDER };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.Verdict = api;
})(typeof self !== "undefined" ? self : this);
