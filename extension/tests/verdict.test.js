const test = require("node:test");
const assert = require("node:assert");
const { combine } = require("../verdict.js");

const base = (decision, rank = null) => ({ final_decision: decision, tranco_rank: rank });
const fakeLogin = { hasPassword: true, brandMismatch: true, brand: "paypal", brandDomains: ["paypal.com"],
                    crossDomainForm: false, insecurePassword: false };

test("fake brand login on unknown site becomes Likely Phishing", () => {
  const r = combine(base("Needs Review"), fakeLogin);
  assert.strictEqual(r.decision, "Likely Phishing");
  assert.ok(r.extra[0].includes("paypal"));
});

test("popular ranked site is never escalated by page signals", () => {
  assert.strictEqual(combine(base("Likely Legitimate", 33), fakeLogin).decision, "Likely Legitimate");
});

test("brand mismatch WITHOUT a password field changes nothing", () => {
  const r = combine(base("Needs Review"), { ...fakeLogin, hasPassword: false });
  assert.strictEqual(r.decision, "Needs Review");
});

test("cross-domain password form raises to Needs Review only", () => {
  const r = combine(base("Insufficient Data"), { hasPassword: true, crossDomainForm: true, brandMismatch: false, insecurePassword: false });
  assert.strictEqual(r.decision, "Needs Review");
});

test("password over http raises to Needs Review", () => {
  const r = combine(base("Insufficient Data"), { hasPassword: true, crossDomainForm: false, brandMismatch: false, insecurePassword: true });
  assert.strictEqual(r.decision, "Needs Review");
});

test("page signals never lower a server verdict", () => {
  assert.strictEqual(combine(base("Likely Phishing"), { hasPassword: false }).decision, "Likely Phishing");
  assert.strictEqual(combine(base("Likely Phishing"), null).decision, "Likely Phishing");
});

const { effective } = require("../verdict.js");

test("server error falls back to page checks only", () => {
  const r = effective({ error: "not_checkable" });
  assert.strictEqual(r.offline, true);
  assert.strictEqual(combine(r, fakeLogin).decision, "Likely Phishing");
});

test("server error and a normal page: nothing to report", () => {
  const r = effective({ error: "api_unreachable" });
  const c = combine(r, { hasPassword: false, brandMismatch: false, crossDomainForm: false, insecurePassword: false });
  assert.strictEqual(c.extra.length, 0);
});

test("a good server result is used unchanged", () => {
  const good = { final_decision: "Likely Legitimate", tranco_rank: 5 };
  assert.strictEqual(effective(good), good);
});

test("a site the user trusts is never escalated by page checks", () => {
  const r = combine({ final_decision: "Likely Legitimate", tranco_rank: null, trusted_by_user: true }, fakeLogin);
  assert.strictEqual(r.decision, "Likely Legitimate");
  assert.strictEqual(r.extra.length, 0);
});
