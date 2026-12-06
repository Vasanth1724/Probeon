// Needs jsdom:  npm install jsdom   (only for this test file)
const test = require("node:test");
const assert = require("node:assert");
const { JSDOM } = require("jsdom");
const { pageSignals, baseDomain } = require("../content.js");

function signals(html, url) {
  const dom = new JSDOM(html, { url });
  return pageSignals(dom.window.document, dom.window.location);
}

test("baseDomain handles two-part suffixes", () => {
  assert.strictEqual(baseDomain("www.bbc.co.uk"), "bbc.co.uk");
  assert.strictEqual(baseDomain("login.paypal.com"), "paypal.com");
});

test("fake PayPal login on another domain", () => {
  const s = signals('<title>Log in to your PayPal account</title><form action="/go"><input type="password"></form>',
                    "https://secure-pay-check.xyz/login");
  assert.ok(s.hasPassword && s.brandMismatch && s.brand === "paypal");
});

test("real PayPal login is not a mismatch", () => {
  const s = signals("<title>Log in to your PayPal account</title><input type='password'>", "https://www.paypal.com/signin");
  assert.ok(s.hasPassword && !s.brandMismatch);
});

test("'Sign in with Google' button in the body is not the page identity", () => {
  const s = signals("<title>Acme Dashboard</title><button>Sign in with Google</button><input type='password'>",
                    "https://app.acme-example.com/login");
  assert.ok(!s.brandMismatch);
});

test("password form posting to another domain", () => {
  const s = signals('<title>Welcome</title><form action="https://collector.evil-example.net/p"><input type="password"></form>',
                    "https://shop-example.com/account");
  assert.ok(s.crossDomainForm);
});

test("same-site form is fine; http page is flagged insecure", () => {
  const ok = signals('<form action="/login"><input type="password"></form>', "https://example.com/");
  assert.ok(!ok.crossDomainForm && !ok.insecurePassword);
  const bad = signals("<input type='password'>", "http://example.com/");
  assert.ok(bad.insecurePassword);
});
