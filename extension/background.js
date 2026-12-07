// Probeon Trust Check - background service worker
importScripts("verdict.js", "local.js");

// Beta server (Render free plan). For a local test server use "http://127.0.0.1:8000".
const API_BASE = "https://https-probeon-onrender-com.onrender.com";
const CACHE_MS = 10 * 60 * 1000;

const STYLES = {
  "Likely Legitimate": { text: "OK", color: "#16a34a" },
  "Needs Review":      { text: "!",  color: "#d97706" },
  "Likely Phishing":   { text: "X",  color: "#dc2626" },
  "Insufficient Data": { text: "?",  color: "#6b7280" },
};

// A page address is valid for checking only if it is http(s). What is actually SENT to the
// server is reduced further by Local.serverUrl(): the site name only, never the page path.
function cleanUrl(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.origin + u.pathname;
  } catch { return null; }
}

// ---- local-first lists (top sites, platforms, reported-phishing hashes) ----
const FEED_REFRESH_MS = 3 * 60 * 60 * 1000;
let localReady = null;
let feedSyncing = false;

async function syncFeed() {
  if (feedSyncing) return;
  feedSyncing = true;
  try {
    const res = await fetch(API_BASE + "/lists/feed", { signal: AbortSignal.timeout(20000) });
    if (res.ok) {
      const data = await res.json();
      await chrome.storage.local.set({ feed: data.hashes, feedTime: Date.now() });
      self.Local.setFeed(data.hashes);
    }
  } catch { /* offline or API down: keep the old list */ }
  feedSyncing = false;
}

function ensureLocal() {
  if (!localReady) {
    localReady = (async () => {
      try {
        const res = await fetch(chrome.runtime.getURL("data/lists.json"));
        self.Local.load(await res.json());
      } catch { /* lists.json missing: everything goes to the server */ }
      const stored = await chrome.storage.local.get(["feed", "feedTime"]);
      if (stored.feed) self.Local.setFeed(stored.feed);
      if (!stored.feedTime || Date.now() - stored.feedTime > FEED_REFRESH_MS) syncFeed();
    })();
  }
  return localReady;
}

async function getCache(key) {
  const store = await chrome.storage.session.get(key);
  const hit = store[key];
  return hit && Date.now() - hit.time < CACHE_MS ? hit.result : null;
}

async function getSettings() {
  const s = await chrome.storage.local.get(["paused", "trusted"]);
  return { paused: !!s.paused, trusted: s.trusted || [] };
}

async function checkUrl(rawUrl, force = false) {
  if (!cleanUrl(rawUrl)) return { error: "not_checkable" };
  const url = self.Local.serverUrl(rawUrl);          // site only: this is all the server ever sees
  // Never judge Probeon's own server (its /docs page would otherwise be checked like any site).
  try { if (new URL(rawUrl).origin === new URL(API_BASE).origin) return { error: "not_checkable" }; } catch {}
  const settings = await getSettings();
  if (settings.paused) return { error: "paused" };
  await ensureLocal();
  const local = await self.Local.decide(rawUrl);       // full URL stays on this device
  if (local && local.final_decision === "Likely Phishing") return local;   // reported URLs beat "trust"
  if (settings.trusted.includes(new URL(rawUrl).hostname.toLowerCase())) {
    return {
      final_decision: "Likely Legitimate", tranco_rank: null, local: true, trusted_by_user: true,
      trust_report: { trust_score: null, risk_level: "Low", unverified_checks: [],
        reasons: ["You marked this site as trusted."] },
    };
  }
  if (local) return local;
  const key = "r:" + url;
  if (!force) {
    const cached = await getCache(key);
    if (cached) return cached;
  }
  let result;
  try {
    const res = await fetch(API_BASE + "/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
      signal: AbortSignal.timeout(30000),
    });
    if (res.status === 400) result = { error: "not_checkable" };
    else if (res.status === 429) return { error: "rate_limited" };   // not cached
    else if (!res.ok) return { error: "server_error" };
    else result = await res.json();
  } catch {
    return { error: "api_unreachable" };                              // not cached
  }
  await chrome.storage.session.set({ [key]: { time: Date.now(), result } });
  return result;
}

// ---- per-tab state: server result + page signals ----
const getTab = async (tabId) => (await chrome.storage.session.get("t:" + tabId))["t:" + tabId] || {};
const setTab = async (tabId, patch) => {
  const next = { ...(await getTab(tabId)), ...patch };
  await chrome.storage.session.set({ ["t:" + tabId]: next });
  return next;
};

function setBadge(tabId, decision) {
  const style = STYLES[decision];
  if (!style) { chrome.action.setBadgeText({ tabId, text: "" }); return; }
  chrome.action.setBadgeText({ tabId, text: style.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: style.color });
}

// Runs inside the web page (must be self-contained).
function showBanner(message) {
  const old = document.getElementById("probeon-banner");
  if (old) old.remove();
  const bar = document.createElement("div");
  bar.id = "probeon-banner";
  bar.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#dc2626;" +
    "color:#fff;font:14px system-ui,sans-serif;padding:10px 16px;display:flex;gap:12px;" +
    "align-items:center;box-shadow:0 2px 8px rgba(0,0,0,.3)";
  const text = document.createElement("span");
  text.style.flex = "1";
  text.textContent = message;
  const close = document.createElement("button");
  close.textContent = "Dismiss";
  close.style.cssText = "background:#fff;color:#dc2626;border:0;border-radius:4px;padding:4px 10px;cursor:pointer";
  close.onclick = () => bar.remove();
  const leave = document.createElement("button");
  leave.textContent = "Leave this page";
  leave.style.cssText = "background:#7f1d1d;color:#fff;border:1px solid #fff;border-radius:4px;padding:4px 10px;cursor:pointer;font-weight:600";
  leave.onclick = () => window.location.replace("about:blank");
  bar.append(text, leave, close);
  document.documentElement.appendChild(bar);
}

// Combine server result and page signals, update badge and warning bar.
async function refresh(tabId) {
  const t = await getTab(tabId);
  if (!t.result) return null;                      // server answer not in yet
  if (t.result.error === "paused") { setBadge(tabId, null); return null; }
  const r = self.Verdict.effective(t.result);
  const combined = self.Verdict.combine(r, t.signals);
  if (r.offline && combined.extra.length === 0) { setBadge(tabId, null); return null; }
  setBadge(tabId, combined.decision);
  if (combined.decision === "Likely Phishing" && t.bannerFor !== combined.decision + combined.extra.join()) {
    const reasons = (r.trust_report && r.trust_report.reasons) || [];
    const why = combined.extra[0] ||
      reasons.find((r) => r.startsWith("Reported as phishing") || r.startsWith("Possible impersonation")) ||
      reasons[0] || "";
    chrome.scripting.executeScript({
      target: { tabId }, func: showBanner,
      args: ["Probeon warning: this page looks like phishing. Do not enter passwords or personal information. " + why],
    }).catch(() => {});
    await setTab(tabId, { bannerFor: combined.decision + combined.extra.join() });
  }
  return combined;
}

async function handleTab(tabId, tabUrl) {
  if (!cleanUrl(tabUrl)) { setBadge(tabId, null); return; }
  const result = await checkUrl(tabUrl);
  await setTab(tabId, { result, url: tabUrl });
  await refresh(tabId);
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && changeInfo.url) {
    // New page in this tab: forget the old signals and banner state.
    chrome.storage.session.remove("t:" + tabId);
    setBadge(tabId, null);
  }
  if (changeInfo.status === "complete" && tab.url) handleTab(tabId, tab.url);
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId);
  if (tab.url) handleTab(tabId, tab.url);
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove("t:" + tabId));

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Signals from the page itself.
  if (msg.type === "page_signals" && sender.tab) {
    setTab(sender.tab.id, { signals: msg.signals }).then(() => refresh(sender.tab.id));
    return false;
  }
  // Popup asks for the result of the current tab.
  if (msg.type === "check") {
    (async () => {
      const result = await checkUrl(msg.url, !!msg.force);
      if (msg.tabId !== undefined) await setTab(msg.tabId, { result });
      if (result.error === "paused") { if (msg.tabId !== undefined) setBadge(msg.tabId, null); sendResponse(result); return; }
      const t = msg.tabId !== undefined ? await getTab(msg.tabId) : {};
      const r = self.Verdict.effective(result);
      const combined = self.Verdict.combine(r, t.signals);
      if (r.offline && combined.extra.length === 0) { sendResponse(result); return; }   // nothing to show
      if (msg.tabId !== undefined) setBadge(msg.tabId, combined.decision);
      sendResponse({ ...r, combined });
    })();
    return true;   // async response
  }
});

// The free server sleeps when idle. A quick request at browser start wakes it, so it is
// ready by the time you open an unknown site. Nothing about you is sent.
function wakeServer() { fetch(API_BASE + "/", { signal: AbortSignal.timeout(90000) }).catch(() => {}); }
chrome.runtime.onStartup.addListener(wakeServer);

// First install: explain in plain words what the extension does and sends.
chrome.runtime.onInstalled.addListener((details) => {
  wakeServer();
  if (details.reason === "install") chrome.tabs.create({ url: chrome.runtime.getURL("welcome.html") });
});
