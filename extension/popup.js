const REPO = "https://github.com/Vasanth1724/Probeon";   // "Report a mistake" opens an issue here

const COLORS = { "Likely Legitimate": "#16a34a", "Needs Review": "#d97706",
                 "Likely Phishing": "#dc2626", "Insufficient Data": "#6b7280" };
const LABELS = {
  "Likely Legitimate": { title: "Likely safe", advice: "No warning signs found. This is not a guarantee." },
  "Needs Review": { title: "Be careful", advice: "We could not confirm this site is trustworthy. Do not enter passwords or payment details unless you are sure." },
  "Likely Phishing": { title: "Likely phishing", advice: "Do not enter any passwords or personal information on this page." },
  "Insufficient Data": { title: "Not enough information", advice: "We could not check this site properly. Be careful with sensitive information." },
};
const ERRORS = {
  not_checkable: "This page can't be checked (browser page, local address or unsupported URL).",
  rate_limited: "Too many checks in a short time. Wait a minute and try again.",
  api_unreachable: "The Probeon server is not answering. It may be waking up, so try again in a minute. Popular sites are still checked on your device.",
  server_error: "The Probeon server returned an error.",
  paused: "Probeon is paused. Untick the box below to turn it back on.",
};

const el = (id) => document.getElementById(id);
let current = { url: "", host: "", decision: "", fromFeed: false, trusted: false };

async function settings() {
  const s = await chrome.storage.local.get(["paused", "trusted"]);
  return { paused: !!s.paused, trusted: s.trusted || [] };
}

function add(parent, tag, text, cls) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.textContent = text;
  parent.append(n);
  return n;
}

function render(result, url, s) {
  const detail = el("detail");
  detail.replaceChildren();
  el("advice").textContent = "";
  el("trust").hidden = true;
  el("recheck").hidden = true;
  try { current.host = new URL(url).hostname; } catch { current.host = ""; }
  el("host").textContent = current.host;
  el("pause").checked = s.paused;

  if (result.error) {
    el("decision").textContent = result.error === "paused" ? "Paused" : "No result";
    el("head").style.background = "#6b7280";
    add(detail, "div", ERRORS[result.error] || "Unknown error.");
    current.decision = "";
    return;
  }

  const report = result.trust_report || {};
  const combined = result.combined || { decision: result.final_decision, extra: [] };
  const label = LABELS[combined.decision] || LABELS["Insufficient Data"];
  current.decision = combined.decision;
  current.fromFeed = !!result.feed_match;
  current.trusted = !!result.trusted_by_user;

  el("decision").textContent = label.title;
  el("head").style.background = COLORS[combined.decision] || "#6b7280";
  el("advice").textContent = result.trusted_by_user ? "You chose to trust this site." : label.advice;

  for (const text of combined.extra) add(detail, "div", "Page check: " + text, "warn");

  // "Check again" only when the answer came from the server (a device decision cannot change).
  el("recheck").hidden = !!result.local;

  // "Trust this site" only where it helps: not on safe sites, not on URLs reported as phishing.
  const worthTrusting = combined.decision !== "Likely Legitimate" || result.trusted_by_user;
  if (worthTrusting && !current.fromFeed && current.host) {
    el("trust").hidden = false;
    el("trust").textContent = s.trusted.includes(current.host.toLowerCase()) ? "Stop trusting this site" : "Trust this site";
  }

  const why = document.createElement("details");
  add(why, "summary", "Why?");
  if (report.trust_score !== null && report.trust_score !== undefined) {
    add(why, "div", "Trust score: " + report.trust_score + "/100");
  }
  const ul = document.createElement("ul");
  for (const reason of report.reasons || []) add(ul, "li", reason);
  why.append(ul);
  detail.append(why);

  if (result.local) add(detail, "div", "Checked on your device. Nothing was sent to any server.", "note");
  if (result.offline) {
    const WHY = {
      not_checkable: "it is a local or unsupported address",
      api_unreachable: "the server did not answer",
      rate_limited: "too many checks in a short time",
      server_error: "the server had a problem",
    };
    add(detail, "div", "The Probeon server could not check this address (" + (WHY[result.server_error] || "no answer") +
        "), so only the page's own contents were checked.", "note");
  }
}

async function run(force) {
  el("decision").textContent = "Checking...";
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const s = await settings();
  if (!tab || !tab.url) { render({ error: "not_checkable" }, "", s); return; }
  current.url = tab.url;
  const result = await chrome.runtime.sendMessage({ type: "check", url: tab.url, tabId: tab.id, force });
  render(result, tab.url, s);
}

el("recheck").addEventListener("click", () => run(true));

el("pause").addEventListener("change", async (e) => {
  await chrome.storage.local.set({ paused: e.target.checked });
  run(false);
});

el("trust").addEventListener("click", async () => {
  const s = await settings();
  const host = current.host.toLowerCase();
  const trusted = s.trusted.includes(host) ? s.trusted.filter((h) => h !== host) : [...s.trusted, host];
  await chrome.storage.local.set({ trusted });
  run(false);
});

el("report").addEventListener("click", () => {
  // Only the site name and the verdict are included, never the full address.
  const body = `Site: ${current.host}\nProbeon said: ${current.decision || "no result"}\nWhat is wrong (a short note):\n`;
  chrome.tabs.create({ url: REPO + "/issues/new?title=" + encodeURIComponent("Wrong verdict: " + current.host) +
                            "&body=" + encodeURIComponent(body) });
});

run(false);
