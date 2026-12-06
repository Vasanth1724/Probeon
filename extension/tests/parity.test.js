const test = require("node:test");
const assert = require("node:assert");
const Local = require("../local.js");
const vectors = require("./url_parity_vectors.json");

// The same vectors are checked by the server's tests/test_url_parity.py.
for (const [url, expected] of Object.entries(vectors)) {
  test("key for " + url, () => assert.strictEqual(Local.normalize(url).key, expected));
}
