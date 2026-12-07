const test = require("node:test");
const assert = require("node:assert");
const Local = require("../local.js");

Local.load({
  top: ["google.com", "github.com", "wikipedia.org", "amazon.jobs", "bbc.co.uk", "github.io", "weebly.com"],
  platforms: ["github.io", "weebly.com", "craftum.io", "sites.google.com"],
});

test("popular site and www are decided locally", async () => {
  const r = await Local.decide("https://www.github.com/anthropics/x?tab=1");
  assert.strictEqual(r.final_decision, "Likely Legitimate");
  assert.strictEqual(r.tranco_rank, 2);
  assert.strictEqual((await Local.decide("https://en.wikipedia.org/wiki/Phishing")).tranco_rank, 3);
  assert.strictEqual((await Local.decide("https://www.bbc.co.uk/news")).tranco_rank, 5);
});

test("anything unusual goes to the server (null)", async () => {
  assert.strictEqual(await Local.decide("https://account.amazon.jobs/x"), null);   // subdomain
  assert.strictEqual(await Local.decide("https://docs.google.com/forms/x"), null);
  assert.strictEqual(await Local.decide("http://github.com"), null);                // not https
  assert.strictEqual(await Local.decide("https://unknown-site.xyz"), null);
  assert.strictEqual(await Local.decide("https://127.0.0.1/"), null);
  assert.strictEqual(await Local.decide("https://xn--pypal-4ve.com"), null);
});

test("pages on shared platforms are never treated as the popular site", async () => {
  assert.strictEqual(await Local.decide("https://evil.github.io/login"), null);
  assert.strictEqual(await Local.decide("https://xx.weebly.com/"), null);           // 2-letter sub on a platform
  assert.strictEqual(await Local.decide("https://sites.google.com/view/x"), null);
});

test("hash matches the Python server (feed_check._h)", async () => {
  assert.strictEqual(await Local.sha256("u:evil-site.xyz/login/verify"),
    "787ffc74fa7d94b86a7c440795a663eb74666f29b999d4f3ed4771659bfccd90");
  assert.strictEqual(Local.normalize("http://www.Evil-Site.xyz/login/verify/?id=1#x").key, "evil-site.xyz/login/verify");
});

test("reported URL is Likely Phishing locally, even on a popular domain", async () => {
  Local.setFeed([await Local.sha256("u:evil-site.xyz/login/verify"), await Local.sha256("u:github.com/bad/page")]);
  const a = await Local.decide("http://evil-site.xyz/login/verify?id=1");
  assert.strictEqual(a.final_decision, "Likely Phishing");
  assert.strictEqual(a.feed_match.type, "exact_url");
  assert.strictEqual((await Local.decide("https://github.com/bad/page")).final_decision, "Likely Phishing");
  assert.strictEqual((await Local.decide("https://github.com/good/page")).final_decision, "Likely Legitimate");
});

test("lists not loaded: always null", async () => {
  Local._state.ready = false;
  assert.strictEqual(await Local.decide("https://github.com"), null);
  Local._state.ready = true;
});

test("only the site name is sent to the server, never the path or query", () => {
  assert.strictEqual(Local.serverUrl("https://shop.example.com/orders/123?token=abc#x"), "https://shop.example.com/");
  assert.strictEqual(Local.serverUrl("http://example.com:8080/a/b"), "http://example.com:8080/");
  assert.strictEqual(Local.serverUrl("https://sites.google.com/view/my-site?x=1"), "https://sites.google.com/view/my-site");
});
