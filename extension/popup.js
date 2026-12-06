const COLORS = { "Likely Legitimate": "#16a34a", "Needs Review": "#d97706",
                 "Likely Phishing": "#dc2626", "Insufficient Data": "#6b7280" };
const ERRORS = {
  not_checkable: "This page can't be checked (browser page, local address or unsupported URL).",
  rate_limited: "Too many checks in a short time. Wait a minute and try again.",
  api_unreachable: "Can't reach the Probeon API. Is the server running on 127.0.0.1:8000?",
  server_error: "The Probeon API returned an error.",
};

const el = (id) => document.getElementById(id);

function render(result, url) {
  const detail = el("detail");
  detail.replaceChildren();
  try { el("host").textContent = new URL(url).hostname; } catch { el("host").textContent = ""; }

  if (result.error) {
    el("decision").textContent = "No result";
    el("head").style.background = "#6b7280";
    const p = document.createElement("div");
    p.textContent = ERRORS[result.error] || "Unknown error.";
    detail.append(p);
    return;
  }

  const report = result.trust_report || {};
  const combined = result.combined || { decision: result.final_decision, extra: [] };
  el("decision").textContent = combined.decision;
  el("head").style.background = COLORS[combined.decision] || "#6b7280";

  for (const text of combined.extra) {          // what the page itself showed
    const warn = document.createElement("div");
    warn.style.cssText = "background:#fef2f2;border:1px solid #fecaca;border-radius:6px;padding:8px;margin-bottom:8px";
    warn.textContent = "Page check: " + text;
    detail.append(warn);
  }

  if (report.trust_score !== null && report.trust_score !== undefined) {
    const s = document.createElement("div");
    s.textContent = "Trust score: " + report.trust_score + "/100";
    detail.append(s);
  }
  if (result.local) {
    const n = document.createElement("div");
    n.className = "note";
    n.textContent = "Decided on your device. This address was not sent to any server.";
    detail.append(n);
  }
  if (result.offline) {
    const n = document.createElement("div");
    n.className = "note";
    n.textContent = "The Probeon server could not check this address (" + result.server_error +
                    "), so only the page's own contents were checked.";
    detail.append(n);
  }
  const ul = document.createElement("ul");
  for (const reason of report.reasons || []) {
    const li = document.createElement("li");
    li.textContent = reason;
    ul.append(li);
  }
  detail.append(ul);
  if (result.offline) return;
  const note = document.createElement("div");
  note.className = "note";
  note.textContent = "A high score means no risk indicators were found. It is not a guarantee that a site is safe.";
  detail.append(note);
}

async function run(force) {
  el("decision").textContent = "Checking...";
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) { render({ error: "not_checkable" }, ""); return; }
  const result = await chrome.runtime.sendMessage({ type: "check", url: tab.url, tabId: tab.id, force });
  render(result, tab.url);
}

el("recheck").addEventListener("click", () => run(true));
run(false);
