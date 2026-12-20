import policies from "./policies.generated.mjs";

const policyPath = /^\/v1\/([a-z0-9][a-z0-9-]{0,62})\/policy\.json$/;
const bearer = /^Bearer ([0-9a-f]{64})$/i;
const encoder = new TextEncoder();

function empty(status, headers = {}) {
  return new Response(null, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

function unauthorized() {
  return empty(401, { "WWW-Authenticate": "Bearer" });
}

function readTokens(secret) {
  try {
    const tokens = JSON.parse(secret);
    return tokens && typeof tokens === "object" && !Array.isArray(tokens) ? tokens : null;
  } catch {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (request.method === "GET" && pathname === "/healthz") {
      return new Response("ok\n");
    }
    const path = policyPath.exec(pathname);
    if (!path || request.method !== "GET") return empty(404);

    const authorization = bearer.exec(request.headers.get("Authorization") ?? "");
    if (!authorization) return unauthorized();
    const tokens = readTokens(env.TOKENS);
    if (!tokens) return empty(503);

    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(authorization[1]));
    const key = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
    if (!Object.hasOwn(tokens, key)) return unauthorized();

    const set = path[1];
    if (tokens[key] !== set || !Object.hasOwn(policies, set)) return empty(404);

    const { body, etag } = policies[set];
    const headers = { "Cache-Control": "no-cache", ETag: etag };
    if (request.headers.get("If-None-Match") === etag) {
      return new Response(null, { status: 304, headers });
    }
    return new Response(body, { headers: { ...headers, "Content-Type": "application/json" } });
  },
};
