// The red warning bar. showBanner() runs INSIDE the web page, so it must be self-contained.
// It is safe to call repeatedly: it will not stack duplicates, it re-appears after a page
// reload (a new document), and it stays hidden once the user dismisses it on this page.
(function (root) {
  function showBanner(message) {
    if (window.__probeonDismissed) return;
    const old = document.getElementById("probeon-banner");
    if (old && old.dataset.msg === message) return;
    if (old) old.remove();
    const bar = document.createElement("div");
    bar.id = "probeon-banner";
    bar.dataset.msg = message;
    bar.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#dc2626;" +
      "color:#fff;font:14px system-ui,sans-serif;padding:10px 16px;display:flex;gap:12px;" +
      "align-items:center;box-shadow:0 2px 8px rgba(0,0,0,.3)";
    const text = document.createElement("span");
    text.style.flex = "1";
    text.textContent = message;
    const close = document.createElement("button");
    close.textContent = "Dismiss";
    close.style.cssText = "background:#fff;color:#dc2626;border:0;border-radius:4px;padding:4px 10px;cursor:pointer";
    close.onclick = () => { window.__probeonDismissed = true; bar.remove(); };
    const leave = document.createElement("button");
    leave.textContent = "Leave this page";
    leave.style.cssText = "background:#7f1d1d;color:#fff;border:1px solid #fff;border-radius:4px;padding:4px 10px;cursor:pointer;font-weight:600";
    leave.onclick = () => window.location.replace("about:blank");
    bar.append(text, leave, close);
    document.documentElement.appendChild(bar);
  }

  const api = { showBanner };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.ProbeonBanner = api;
})(typeof self !== "undefined" ? self : this);
