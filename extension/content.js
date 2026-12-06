// Probeon page-level checks. Runs inside every page, entirely locally:
// nothing from the page is sent anywhere except a few yes/no signals to the extension.
(function () {
  // Brand name (as it appears in a page title) -> real domains of that brand.
  const BRANDS = {
    "paypal": ["paypal.com"], "microsoft": ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"],
    "outlook": ["outlook.com", "live.com", "office.com", "microsoft.com", "microsoftonline.com"],
    "office 365": ["office.com", "microsoft.com", "microsoftonline.com"],
    "microsoft 365": ["office.com", "microsoft.com", "microsoftonline.com"],
    "onedrive": ["live.com", "microsoft.com", "office.com"],
    "google": ["google.com", "gmail.com", "youtube.com", "gstatic.com"], "gmail": ["google.com", "gmail.com"],
    "apple": ["apple.com", "icloud.com"], "icloud": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.jobs", "amazonaws.com", "aws.amazon.com"],
    "netflix": ["netflix.com"], "facebook": ["facebook.com", "fb.com", "meta.com"], "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"], "linkedin": ["linkedin.com"], "twitter": ["twitter.com", "x.com"],
    "dropbox": ["dropbox.com"], "docusign": ["docusign.com", "docusign.net"], "adobe": ["adobe.com"],
    "dhl": ["dhl.com"], "fedex": ["fedex.com"], "usps": ["usps.com"],
    "chase": ["chase.com"], "wells fargo": ["wellsfargo.com"], "bank of america": ["bankofamerica.com"],
    "citibank": ["citi.com", "citibank.com"], "hsbc": ["hsbc.com"],
    "binance": ["binance.com", "binance.us"], "coinbase": ["coinbase.com"], "metamask": ["metamask.io"],
    "steam": ["steampowered.com", "steamcommunity.com"], "spotify": ["spotify.com"], "ebay": ["ebay.com"],
    "walmart": ["walmart.com"], "verizon": ["verizon.com"], "xfinity": ["xfinity.com", "comcast.com"],
    "state bank of india": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"], "hdfc bank": ["hdfcbank.com"],
    "icici bank": ["icicibank.com"], "axis bank": ["axisbank.com"], "paytm": ["paytm.com"],
    "flipkart": ["flipkart.com"], "irctc": ["irctc.co.in"], "github": ["github.com", "githubusercontent.com"],
  };

  // Common two-part public suffixes, so "bbc.co.uk" is treated as one domain.
  const TWO_PART = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "net.in",
    "org.in", "gov.in", "ac.in", "co.jp", "or.jp", "ne.jp", "com.br", "com.cn", "com.mx", "co.za", "co.nz", "com.sg",
    "com.tr", "com.ar", "com.hk", "com.tw", "co.kr", "co.id", "com.my", "com.pk", "com.ng", "com.eg", "com.sa"]);

  function baseDomain(host) {
    host = (host || "").toLowerCase().replace(/\.$/, "");
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) return host;
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    const last2 = parts.slice(-2).join(".");
    return TWO_PART.has(last2) ? parts.slice(-3).join(".") : last2;
  }

  function brandInTitle(text) {
    const t = " " + text.toLowerCase().replace(/[^a-z0-9 ]+/g, " ").replace(/\s+/g, " ") + " ";
    for (const name of Object.keys(BRANDS)) {
      if (t.includes(" " + name + " ")) return name;
    }
    return null;
  }

  function pageSignals(doc, loc) {
    const host = loc.hostname;
    const here = baseDomain(host);
    const passwords = doc.querySelectorAll('input[type="password"]');
    const hasPassword = passwords.length > 0;

    let crossDomainForm = false;
    passwords.forEach((input) => {
      const form = input.form;
      if (!form) return;
      const action = form.getAttribute("action");
      if (!action) return;
      try {
        const u = new URL(action, loc.href);
        if ((u.protocol === "http:" || u.protocol === "https:") && baseDomain(u.hostname) !== here) {
          crossDomainForm = true;
        }
      } catch (e) { /* ignore unparsable actions */ }
    });

    // Only the title and site-name meta tags: text in the page body (like a
    // "Sign in with Google" button) must not count as the page's identity.
    const metaNames = ["og:site_name", "application-name", "apple-mobile-web-app-title"];
    let identity = doc.title || "";
    metaNames.forEach((n) => {
      const m = doc.querySelector(`meta[property="${n}"], meta[name="${n}"]`);
      if (m && m.content) identity += " " + m.content;
    });

    const brand = brandInTitle(identity);
    let brandMismatch = false, brandDomains = [];
    if (brand) {
      brandDomains = BRANDS[brand];
      brandMismatch = !brandDomains.some((d) => here === baseDomain(d) || host === d || host.endsWith("." + d));
    }

    return {
      hasPassword,
      crossDomainForm,
      insecurePassword: hasPassword && loc.protocol === "http:",
      brandMismatch,
      brand: brandMismatch ? brand : null,
      brandDomains: brandMismatch ? brandDomains : [],
    };
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { pageSignals, baseDomain, brandInTitle };
    return;
  }

  let lastSent = "";
  function send() {
    try {
      const signals = pageSignals(document, location);
      const key = JSON.stringify(signals);
      if (key === lastSent) return;            // only report changes
      lastSent = key;
      chrome.runtime.sendMessage({ type: "page_signals", signals });
    } catch (e) { /* extension reloaded or page restricted */ }
  }
  send();
  setTimeout(send, 2500);                      // login forms are often built by scripts
  setTimeout(send, 7000);
})();
