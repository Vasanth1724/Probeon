// Needs jsdom:  npm install jsdom   (only for this test file)
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

const html = fs.readFileSync(path.join(__dirname, "../popup.html"), "utf8").replace(/<script[^>]*><\/script>/, "");
const code = fs.readFileSync(path.join(__dirname, "../popup.js"), "utf8");
const tick = () => new Promise((r) => setTimeout(r, 30));

async function open({ url, result, stored = {} }) {
  const dom = new JSDOM(html, { runScripts: "outside-only" });
  const created = [];
  const store = { ...stored };
  dom.window.chrome = {
    storage: { local: {
      get: async (keys) => Object.fromEntries(keys.filter((k) => k in store).map((k) => [k, store[k]])),
      set: async (o) => Object.assign(store, o),
    } },
    tabs: { query: async () => [{ id: 1, url }], create: (o) => created.push(o) },
    runtime: { sendMessage: async () => result },
  };
  dom.window.eval(code);
  await tick();
  return { doc: dom.window.document, created, store, win: dom.window };
}

const text = (doc, id) => doc.getElementById(id).textContent;

test("safe popular site", async () => {
  const { doc } = await open({ url: "https://github.com/x", result: {
    final_decision: "Likely Legitimate", local: true, tranco_rank: 33,
    trust_report: { trust_score: null, reasons: ["github.com is one of the 20,000 most visited websites (rank 33)."] },
    combined: { decision: "Likely Legitimate", extra: [] } } });
  assert.strictEqual(text(doc, "decision"), "Likely safe");
  assert.strictEqual(text(doc, "host"), "github.com");
  assert.ok(doc.getElementById("trust").hidden, "no 'Trust' button on a site that is already safe");
  assert.ok(doc.getElementById("recheck").hidden, "no 'Check again' for a device decision");
  assert.ok(doc.body.textContent.includes("Checked on your device"));
  assert.ok(doc.querySelector("details li"));
});

test("phishing page with page-check warning", async () => {
  const { doc } = await open({ url: "https://x.example/", result: {
    final_decision: "Needs Review", trust_report: { reasons: [] },
    combined: { decision: "Likely Phishing", extra: ['This page asks for a password and presents itself as "paypal".'] } } });
  assert.strictEqual(text(doc, "decision"), "Likely phishing");
  assert.ok(doc.querySelector(".warn").textContent.includes("paypal"));
  assert.ok(text(doc, "advice").includes("Do not enter"));
});

test("reported URL: no 'trust' button", async () => {
  const { doc } = await open({ url: "https://bad.example/p", result: {
    final_decision: "Likely Phishing", local: true, feed_match: { type: "exact_url" },
    trust_report: { trust_score: 0, reasons: ["Reported as phishing"] },
    combined: { decision: "Likely Phishing", extra: [] } } });
  assert.ok(doc.getElementById("trust").hidden);
});

test("paused state", async () => {
  const { doc } = await open({ url: "https://github.com", stored: { paused: true }, result: { error: "paused" } });
  assert.strictEqual(text(doc, "decision"), "Paused");
  assert.ok(doc.getElementById("pause").checked);
});

test("trust button toggles the host in storage", async () => {
  const { doc, store, win } = await open({ url: "https://small-shop.example/", result: {
    final_decision: "Needs Review", trust_report: { reasons: [] }, combined: { decision: "Needs Review", extra: [] } } });
  doc.getElementById("trust").click(); await tick();
  assert.deepStrictEqual(Array.from(store.trusted), ["small-shop.example"]);
});

test("report button opens an issue with the host only, never the path", async () => {
  const { doc, created } = await open({ url: "https://small-shop.example/secret/path?token=abc", result: {
    final_decision: "Needs Review", trust_report: { reasons: [] }, combined: { decision: "Needs Review", extra: [] } } });
  doc.getElementById("report").click();
  assert.strictEqual(created.length, 1);
  assert.ok(created[0].url.startsWith("https://github.com/Vasanth1724/Probeon/issues/new"));
  assert.ok(decodeURIComponent(created[0].url).includes("small-shop.example"));
  assert.ok(!created[0].url.includes("secret") && !created[0].url.includes("token"));
});

test("'Be careful' site from the server: Trust and Check again are offered", async () => {
  const { doc } = await open({ url: "https://small-shop.example/", result: {
    final_decision: "Needs Review", trust_report: { reasons: ["x"] }, combined: { decision: "Needs Review", extra: [] } } });
  assert.ok(!doc.getElementById("trust").hidden);
  assert.ok(!doc.getElementById("recheck").hidden);
  assert.strictEqual(doc.getElementById("decision").textContent, "Be careful");
});

test("a trusted site shows 'Stop trusting this site'", async () => {
  const { doc } = await open({ url: "https://small-shop.example/", stored: { trusted: ["small-shop.example"] }, result: {
    final_decision: "Likely Legitimate", local: true, trusted_by_user: true, trust_report: { reasons: ["You marked this site as trusted."] },
    combined: { decision: "Likely Legitimate", extra: [] } } });
  assert.strictEqual(doc.getElementById("trust").textContent, "Stop trusting this site");
});

test("offline note uses plain words, not error codes", async () => {
  const { doc } = await open({ url: "http://127.0.0.1:8080/login.html", result: {
    final_decision: "Insufficient Data", offline: true, server_error: "not_checkable", trust_report: { reasons: [] },
    combined: { decision: "Needs Review", extra: ["This page asks for a password over an unencrypted (http) connection."] } } });
  const note = doc.querySelector(".note").textContent;
  assert.ok(note.includes("local or unsupported address"));
  assert.ok(!note.includes("not_checkable"));
});
