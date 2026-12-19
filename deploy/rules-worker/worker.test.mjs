import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import policies from "./policies.generated.mjs";
import worker from "./worker.mjs";

const [set, doc] = Object.entries(policies)[0];
const path = `/v1/${set}/policy.json`;
const token = "0".repeat(64);
const hash = createHash("sha256").update(token).digest("hex");
const env = { TOKENS: JSON.stringify({ [hash]: set }) };
const auth = { Authorization: `Bearer ${token}` };

function get(path, headers, bindings = env) {
  return worker.fetch(new Request(new URL(path, "https://rules.example.test"), { headers }), bindings);
}

test("only an authorized cluster can fetch a policy or get a 304", async () => {
  const response = await get(path, auth);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Content-Type"), "application/json");
  assert.equal(response.headers.get("Cache-Control"), "no-cache");
  assert.equal(await response.text(), doc.body);
  const etag = response.headers.get("ETag");
  assert.equal(etag, `"${createHash("sha256").update(doc.body).digest("hex")}"`);
  assert.equal((await get(path, { ...auth, "If-None-Match": etag })).status, 304);
  assert.equal((await get(path, { "If-None-Match": etag })).status, 401);
  assert.equal((await get(path, { Authorization: `Bearer ${"1".repeat(64)}` })).status, 401);
  const otherSet = set === "another-set" ? "different-set" : "another-set";
  assert.equal((await get(path, auth, { TOKENS: JSON.stringify({ [hash]: otherSet }) })).status, 404);
  assert.equal((await get(path, auth, {})).status, 503);
});

test("health check is available without a token", async () => {
  const response = await get("/healthz", undefined, {});
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "ok\n");
});
