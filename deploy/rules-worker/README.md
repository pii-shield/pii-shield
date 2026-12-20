# Rules on a Cloudflare Worker

Use this example from a **private copy of the PII-Shield repository**.
Replace the sample in `deploy/rules-worker/policies/` with one JSON file
per set. The filename without `.json` is the set slug. The build checks
each policy with the scanner's parser, adds the commit as `revision`, and
checks the final JSON against the operator's 256 KiB limit. Keep `salt` and
`fail_policy` in the pod spec.

## Build and test

Run these commands from the repository root with Go and Node.js installed.

```bash
go run ./deploy/rules-worker ./deploy/rules-worker/policies "$(git rev-parse HEAD)" \
  > deploy/rules-worker/policies.generated.mjs &&
node --test deploy/rules-worker/worker.test.mjs
```

To try the Worker through HTTP, generate a token with `openssl rand -hex 32`.
Store the token securely and compute its lowercase SHA-256 digest without a
trailing newline using `printf '%s' "$token" | openssl dgst -sha256`, where
`token` holds the generated value. In `deploy/rules-worker/.dev.vars`, set
`TOKENS` to a JSON object mapping digests to set slugs.

```dotenv
TOKENS='{"<64-character lowercase hex digest>":"payments"}'
```

From `deploy/rules-worker`, run `npx wrangler@4 dev`. Request
`http://localhost:8787/healthz` for a health check. The policy at
`http://localhost:8787/v1/payments/policy.json` requires the original token
as an `Authorization: Bearer …` header. Retry with the response's `ETag`
in `If-None-Match` to check for a `304` response.

## Deploy and connect a cluster

1. Set the Worker name in `wrangler.jsonc`. From this directory, run
   `npx wrangler@4 login` and `npx wrangler@4 deploy`.
2. Run `npx wrangler@4 secret put TOKENS` and enter the production JSON
   map. Use a fresh token for each cluster. Keep the map in a password
   manager because the command replaces the whole value.
3. Store the original token in a Secret as described in
   [Connect a cluster](../../docs/rules-server.md#connect-a-cluster).
   Set `remoteConfig.url` to the deployed Worker's HTTPS URL followed by
   `/v1/payments/policy.json`. Use the Secret for `headerSecretRef` and check
   `RemoteSynced` on the policy.

For an automated deployment, run the build and test on pull requests and
`npx wrangler@4 deploy` from this directory after a merge to the private
repository's main branch. Configure `CLOUDFLARE_API_TOKEN` and
`CLOUDFLARE_ACCOUNT_ID` as repository secrets. Create and rotate `TOKENS`
separately. See [Cloudflare's secrets guide](https://developers.cloudflare.com/workers/configuration/secrets/).
