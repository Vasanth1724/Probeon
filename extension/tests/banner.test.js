// Needs jsdom:  npm install jsdom   (only for this test file)
const test = require("node:test");
const assert = require("node:assert");
const { JSDOM } = require("jsdom");
const { showBanner } = require("../banner.js");

// Run the function the way Chrome does: its source is injected into the page.
const run = (win, msg) => win.eval("(" + showBanner.toString() + ")(" + JSON.stringify(msg) + ")");
const bars = (win) => win.document.querySelectorAll("#probeon-banner").length;

test("shows the bar, and does not stack duplicates", () => {
  const { window: w } = new JSDOM("<body></body>", { runScripts: "outside-only" });
  run(w, "warning A"); run(w, "warning A"); run(w, "warning A");
  assert.strictEqual(bars(w), 1);
});

test("a changed message replaces the old bar", () => {
  const { window: w } = new JSDOM("<body></body>", { runScripts: "outside-only" });
  run(w, "warning A"); run(w, "warning B");
  assert.strictEqual(bars(w), 1);
  assert.ok(w.document.getElementById("probeon-banner").textContent.includes("warning B"));
});

test("after Dismiss it stays hidden on that page", () => {
  const { window: w } = new JSDOM("<body></body>", { runScripts: "outside-only" });
  run(w, "warning A");
  [...w.document.querySelectorAll("button")].find((b) => b.textContent === "Dismiss").click();
  assert.strictEqual(bars(w), 0);
  run(w, "warning A");
  assert.strictEqual(bars(w), 0);
});

test("a reloaded page (a new document) gets the bar again", () => {
  const first = new JSDOM("<body></body>", { runScripts: "outside-only" }).window;
  run(first, "warning A");
  const reloaded = new JSDOM("<body></body>", { runScripts: "outside-only" }).window;   // same address, new document
  run(reloaded, "warning A");
  assert.strictEqual(bars(reloaded), 1);
});

test("the Leave button is present", () => {
  const { window: w } = new JSDOM("<body></body>", { runScripts: "outside-only" });
  run(w, "warning A");
  assert.ok([...w.document.querySelectorAll("button")].some((b) => b.textContent === "Leave this page"));
});
