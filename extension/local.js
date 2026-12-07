// Probeon local-first checks: decide popular sites and already-reported phishing URLs
// on the user's own device, without sending the address anywhere.
(function (root) {
  const state = { top: new Map(), platforms: new Set(), feed: new Set(), ready: false };

  function load(data) {
    state.top = new Map(data.top.map((d, i) => [d, i + 1]));      // domain -> rank
    state.platforms = new Set(data.platforms);
    state.ready = true;
  }
  function setFeed(hashes) { state.feed = new Set(hashes); }

  async function sha256(text) {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  // Must match feed_check._norm() on the server: no scheme, no "www.", no query/fragment.
  function normalize(urlStr) {
    const u = new URL(urlStr);
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "").replace(/^www\./, "");
    return { host, key: host + u.pathname.replace(/\/+$/, ""), protocol: u.protocol };
  }

  function onPlatform(host) {
    const labels = host.split(".");
    for (let i = 0; i < labels.length; i++) {
      if (state.platforms.has(labels.slice(i).join("."))) return true;
    }
    return false;
  }

  function baseOf(host) {
    const labels = host.split(".");
    for (const n of [2, 3]) {
      if (labels.length < n) continue;
      const base = labels.slice(-n).join(".");
      if (state.top.has(base)) {
        return { base, rank: state.top.get(base), sub: labels.slice(0, -n).join(".") };
      }
    }
    return null;
  }

  // Only the host itself, "www", mobile and language-code subdomains are accepted
  // locally. Anything else (docs., account., go123., ...) goes to the server.
  const allowedSub = (s) => s === "" || s === "www" || s === "m" || s === "mobile" ||
                            /^[a-z]{2}$/.test(s) || /^[a-z]{2}-[a-z]{2}$/.test(s);

  async function decide(urlStr) {
    if (!state.ready) return null;
    let n;
    try { n = normalize(urlStr); } catch { return null; }
    if (n.protocol !== "https:" && n.protocol !== "http:") return null;

    // 1. Exact URL reported as phishing (works for http and https, any site)
    if (state.feed.size && state.feed.has(await sha256("u:" + n.key))) {
      return {
        final_decision: "Likely Phishing", tranco_rank: null, local: true,
        feed_match: { type: "exact_url", source: "OpenPhish" },
        trust_report: { trust_score: 0, risk_level: "High", unverified_checks: [],
          reasons: ["Reported as phishing in the OpenPhish feed (checked on your device)."] },
      };
    }

    // 2. Popular site
    if (n.protocol !== "https:") return null;
    if (/^[\d.]+$/.test(n.host) || n.host.includes(":") || n.host.includes("xn--")) return null;
    if (onPlatform(n.host)) return null;
    const b = baseOf(n.host);
    if (!b || !allowedSub(b.sub)) return null;
    return {
      final_decision: "Likely Legitimate", tranco_rank: b.rank, local: true,
      trust_report: { trust_score: null, risk_level: "Low", unverified_checks: [],
        reasons: [`${b.base} is one of the 20,000 most visited websites (rank ${b.rank}).`,
                  "Checked on your device: nothing was sent to the Probeon server."] },
    };
  }

  // What is sent to the server: only the site (scheme + host), never the page path or query.
  // Exception: sites where each page belongs to a different owner and the path IS the site.
  const PATH_HOSTS = new Set(["sites.google.com"]);
  function serverUrl(rawUrl) {
    const u = new URL(rawUrl);
    return PATH_HOSTS.has(u.hostname.toLowerCase()) ? u.origin + u.pathname : u.origin + "/";
  }

  const api = { load, setFeed, decide, normalize, sha256, serverUrl, _state: state };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.Local = api;
})(typeof self !== "undefined" ? self : this);
