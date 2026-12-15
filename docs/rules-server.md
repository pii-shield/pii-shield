# Rule server

The rule server keeps the rule sets of your clusters in one place. A
security team edits a set in the browser, sees on the real scanner what a
draft does to pasted log lines, publishes a version, and every cluster whose
`PiiPolicy` names the set pulls it with a read-only token, without a pod
restart. Nothing about a cluster is sent to the server: the operator only
asks for a file, unless the cluster turns on the stats channel, which sends
counters only ([Stats from clusters](#stats-from-clusters)). You run the
server yourself, inside your own perimeter; see
[Install it yourself](#install-it-yourself).

This is the first version (milestone 3.0, issue #95). What it does not do
yet is listed at the end. Publications can be signed with a key that only
the publisher holds, and a cluster can be told to accept nothing else; see
[Signed publications](#signed-publications).

## First steps

This part is for someone who was given the address of a rule server and
wants their cluster to take its rules from it. Running a server of your
own is the next section.

1. **Sign in.** Open the server's address in a browser, enter your e-mail
   address and press **Send me a sign-in link**. Open the link from the
   mail and press **Sign in**. The link works once, for fifteen minutes.
   The first time you sign in, an organization is created for you.
2. **Create a rule set.** Press **New rule set**, give it a short name such
   as `payments`, and press **Create**. One set is usually one cluster or
   one group of services.
3. **Write the rules.** On the **Rules** tab list the keys whose values
   must always be hidden (`password`, `token`, your own field names), add
   patterns for your own identifiers if you have any, and press
   **Validate**. It tells you whether every sidecar will accept the set.
4. **Try them.** On the **Preview** tab paste a few lines of your real logs
   and press **Preview with the draft**. You see each line as it goes in
   and as it would come out.
5. **Save and publish.** Back on **Rules**, press **Save as a new version**.
   On the **Versions** tab press **Publish** next to that version. Only the
   published version reaches clusters.
6. **Get the token.** On the **Tokens** tab type a name for the cluster
   (`prod-eu`), leave the kind at **reads rules** and press **Issue**. Copy the long string that starts with
   `psr_` now: it is shown once. It is the key that lets that cluster, and
   only it, read this set.
7. **Give the token to the cluster.** In the namespace where your
   `PiiPolicy` lives, store it as a Secret:

   ```bash
   kubectl create secret generic rules-token -n payments \
     --from-literal=authorization="Bearer psr_…"
   ```

8. **Point the policy at the server.** The **Connect a cluster** tab shows
   the `remoteConfig` block with this set's address already filled in.
   Add it to your `PiiPolicy` and apply it. The operator from release 3.0
   on is needed for `remoteConfig`.
9. **Check.** After a minute the policy reports the pull:

   ```bash
   kubectl get piipolicy default -n payments \
     -o jsonpath='{.status.conditions[?(@.type=="RemoteSynced")].status}'
   ```

   `True` means the cluster has your rules. Running sidecars pick them up
   without a restart.

To change the rules later, repeat steps 3 to 5: clusters take the new
published version within their pull interval (five minutes by default). If
a token leaks or a cluster is retired, issue a new token, update the Secret
and press **Revoke** next to the old one; it stops working at once.

## Install it yourself

The rule server is a program you run yourself. Nobody hosts it for you, and
nothing here needs an account with PII-Shield. You need one machine you
control, or a Cloudflare account of your own for the
[Worker variant](#without-a-server-a-worker-on-your-own-cloudflare-account).

Pick the path that fits:

| You want | Path | Needs |
| --- | --- | --- |
| to look at the panel and try a rule set, on your laptop | [Try it](#try-it-on-your-laptop) | Docker, or Go |
| a server your clusters can reach, with HTTPS and a backup | [One machine](#on-one-machine-with-docker-compose) | a machine with Docker, a domain, a bucket |
| several server processes | [Several instances](#several-instances) | Postgres 14 or later |
| no server at all | [A Worker](#without-a-server-a-worker-on-your-own-cloudflare-account) | a Cloudflare account, a private git repository |

The image is `ghcr.io/pii-shield/pii-shield-rules` (the same tags as the
other images, from the 3.0 release on; `latest` follows the newest release).
It is a distroless image with one static binary, running as user 65532, and
it keeps one SQLite file in `/data`, or uses Postgres.

### Try it on your laptop

You need Docker. Nothing else.

1. **Start the server.**

   ```bash
   docker run -d --name pii-shield-rules \
     -p 127.0.0.1:8080:8080 \
     -v pii-shield-rules:/data \
     ghcr.io/pii-shield/pii-shield-rules:3.0.0 --single-tenant
   ```

   This is one organization named `default` and no sign-in. Without
   `RULES_ADMIN_TOKEN` the panel and the API are open to anyone who reaches
   the address, which is fine on `127.0.0.1` and wrong anywhere else. The
   server says so in its log. A named volume as above works as it is; a
   bind mount must be writable by uid 65532.

2. **Check it.**

   ```bash
   curl http://127.0.0.1:8080/healthz      # ok
   curl http://127.0.0.1:8080/api/me       # "mode": "single-tenant"
   ```

   Then open `http://127.0.0.1:8080/` in a browser.

3. **Use it.** Follow [First steps](#first-steps) from step 2, or call the
   API from [The API](#the-api). In single-tenant mode the org slug is
   `default`, and no header is needed.

**Admin token and the panel.** If you add `-e RULES_ADMIN_TOKEN=…`, every
API call must carry `Authorization: Bearer …`. A browser cannot send that
header, so the panel then shows a sign-in page that a single-tenant server
cannot complete. Use the panel without a token (on `127.0.0.1` or behind a
port-forward), or use the token with `curl` only. To get a token:

```bash
openssl rand -hex 24
```

Without Docker, build the binary with Go (the module asks for Go 1.26.9 or later; an
older `go` command fetches the toolchain by itself):

```bash
cd rules && go build -o rules-server ./cmd/rules-server
./rules-server --single-tenant --listen 127.0.0.1:8080
```

This writes `rules.db` in the current folder. To build the image from the
repository instead, build from the root, not from `rules/`, because the
rules module takes `pkg/scanner` from the root module:

```bash
docker build -t pii-shield-rules -f rules/Dockerfile .
```

**Update** a container that uses a named volume by starting a new one on the
same volume. The data stays:

```bash
docker rm -f pii-shield-rules
docker run -d --name pii-shield-rules -p 127.0.0.1:8080:8080 \
  -v pii-shield-rules:/data ghcr.io/pii-shield/pii-shield-rules:<new version> --single-tenant
```

**Remove** it, and its data:

```bash
docker rm -f pii-shield-rules
docker volume rm pii-shield-rules
```

### On one machine with Docker Compose

For a server that clusters and colleagues reach, use the deploy kit in
[`deploy/rules-server`](../deploy/rules-server/): the server, Caddy for
HTTPS with a certificate it gets and renews itself, and Litestream copying
the database to an S3-compatible bucket, with a restore on an empty disk.
Its README is the step-by-step guide. In short, you need:

- a machine with Docker and Docker Compose (1 vCPU, 1 GB of memory and
  10 GB of disk are plenty);
- a domain name whose `A` record points at the machine, and ports 80 and
  443 open;
- a bucket in any S3-compatible storage and a key for it (the backup);
- an SMTP account for the sign-in links, needed only if other people sign
  in. Without SMTP the links are written to `docker compose logs rules`.

```bash
git clone https://github.com/pii-shield/pii-shield.git
cd pii-shield/deploy/rules-server
cp .env.example .env && chmod 600 .env
$EDITOR .env
docker compose up -d
curl https://<your domain>/healthz       # ok
```

The kit's README also covers the first organization, backups and a restore
test, upgrades, removal and what to watch.

### Several instances

Point every instance at the same Postgres database and put them behind one
load balancer:

```bash
docker run -d -p 127.0.0.1:8080:8080 \
  -e RULES_DB='postgres://rules:…@db.internal:5432/rules?sslmode=require' \
  -e RULES_BASE_URL=https://rules.example.com -e RULES_SMTP_ADDR=… \
  ghcr.io/pii-shield/pii-shield-rules:3.0.0
```

The first instance creates the tables; one that starts at the same time
waits for it. Everything the instances share is in the database: rule
sets, versions, publications, tokens, signing keys, the activity log,
reports, sign-in links and sessions, so a link mailed by one instance
signs in through another, and a session works on any. Versions and
publications of one set are numbered one after the other even when two
instances write at once. The database user needs the right to create tables
the first time. Postgres 14 or later.

What stays per instance: the rate limits on sign-in and on pulls. With
`N` instances behind a balancer a client gets up to `N` times the limit.
Back up the database with your usual Postgres tools. This path is not
covered by the checks in "What was tried" below.

### Flags and environment

Every flag has an environment variable; the flag wins when both are set.

| Flag | Env | Default | What it does |
| --- | --- | --- | --- |
| `--listen` | `RULES_LISTEN` | `:8080` | Address to listen on. |
| `--db` | `RULES_DB` | `rules.db` (`/data/rules.db` in the image) | The SQLite file, WAL mode; or a `postgres://` URL, which several server processes can share. The log shows the URL with its password masked. |
| `--single-tenant` | `RULES_SINGLE_TENANT=true` | off | One organization `default`, no sign-in; for a server behind your own access control. |
| `--policy-rate` | | `1` | `policy.json` pulls allowed per token per second (burst 10). |
| `--base-url` | `RULES_BASE_URL` | required with SMTP; otherwise `http://localhost:<port>` from `--listen` | Public address of the server (`https://rules.example.com`), the only source of the sign-in links. They are never built from the request's `Host` header, which a client chooses: a forged `Host` would otherwise mail a real sign-in token inside a link to another site. With `RULES_SMTP_ADDR` set and no base URL the server refuses to start. |
| `--signup` | `RULES_SIGNUP=open\|invite` | `open` | `open`: a new address creates its own organization by signing in. `invite`: only invited addresses can sign in. |
| `--trust-proxy` | `RULES_TRUST_PROXY=true` | off | Read the client address from `X-Forwarded-For`. Only behind a proxy you control, because the rate limits key on that address. |
| `--insecure-cookies` | `RULES_INSECURE_COOKIES=true` | off | Session cookie without `Secure`, for plain http on localhost. |
| `--metrics-listen` | `RULES_METRICS_LISTEN` | off | Address of a separate listener for Prometheus `/metrics`, such as `127.0.0.1:9091`. Keep it off the public address. |
| `--access-log` | `RULES_ACCESS_LOG=false` turns it off | on | One log line per request: method, path, route, status, time, client address, and the token prefix or the caller. Health checks are not logged. |
| | `RULES_ADMIN_TOKEN` | unset | A token that opens every organization to `curl` (`Authorization: Bearer …`). Optional once people sign in through the panel. |
| | `RULES_SMTP_ADDR` | unset | `host:port` of the mail server for the sign-in links. Port 465 is TLS at once; any other port starts clear and upgrades with STARTTLS, which is required when a password is set, so a password never crosses the wire in clear. |
| | `RULES_SMTP_USER`, `RULES_SMTP_PASSWORD` | unset | SMTP credentials (PLAIN). |
| | `RULES_MAIL_FROM` | unset | The sender address; required when `RULES_SMTP_ADDR` is set. |

Without `RULES_SMTP_ADDR` a multi-tenant server writes the sign-in links to
its log with a warning instead of mailing them. That is enough for a laptop
and for a self-hosted copy whose log only its operators read; it is not
enough for a server other people sign in to.

### In front of it

[`deploy/rules-server`](../deploy/rules-server/) is a ready setup for one
machine with Docker Compose: the server, Caddy for HTTPS, and Litestream
copying the database to a bucket, with a restore on an empty disk.

Otherwise, put TLS in front of the server, a reverse proxy or an ingress, and pass the
client address on (`--trust-proxy`) and set the public address (`--base-url`). The operator
refuses an `http://` source unless the policy sets `allowInsecure`, and the
session cookie carries `Secure`, so a plain-http server works only on
localhost with `--insecure-cookies`.

The database is one file in WAL mode. Back it up with SQLite's own copy
(`sqlite3 /data/rules.db ".backup /backup/rules.db"`) or with Litestream;
copying the file while the server runs can miss the write-ahead log. A
SQLite file serves one process; a second instance on the same file is not
supported. For more than one, use Postgres.

## Without a server: a Worker on your own Cloudflare account

If you do not want to run a server, a cluster can pull its rules from a
small Cloudflare Worker that you deploy to your own account. The rules live
in a private git repository, one JSON file per set. A pull request is the
review, the git history is the list of versions, and `git revert` is the
rollback. You give up the panel, the preview on pasted log lines and
self-service tokens: rules are edited in git, and you issue the tokens.

The Worker only has to answer what a `PiiPolicy` with `spec.remoteConfig`
pulls, the same contract as the server's `policy.json`:

| Request | Answer |
| --- | --- |
| `GET /v1/<set>/policy.json` with the `Authorization: Bearer <token>` of that set | `200`, the file, an `ETag`, `Cache-Control: no-cache` |
| the same with `If-None-Match: <etag>` | `304` |
| no token, or an unknown one | `401` |
| a token of another set, or a set that does not exist | `404` |
| `GET /healthz` | `ok` |

An example Worker with these answers is not in this repository yet. This
section describes how such a Worker works, and you can write one in a few
dozen lines:

- `rules/<set>.json` holds the sets. A set is the same JSON as in
  [Organizations, sets, versions, tokens](#organizations-sets-versions-tokens):
  no `salt`, no `fail_policy`.
- A build step checks every file with the scanner's own parser
  (`scanner.ParsePolicyJSON`), so a file it accepts is a file every sidecar
  accepts, and bakes the files into the Worker. It adds `revision`, the git
  commit.
- The Worker stores only hashes: a secret `TOKENS` holds a JSON object of
  `sha256(token) -> set`. A token is a random string you make yourself;
  keep the object in a password manager, because `wrangler secret put`
  replaces it whole.
- A GitHub Action validates and tests on every pull request and runs
  `wrangler deploy` on a merge to `main`, with `CLOUDFLARE_API_TOKEN` and
  `CLOUDFLARE_ACCOUNT_ID` as repository secrets of your own account.
- The cluster side is the same as for the server: a Secret with
  `Bearer <token>`, and `remoteConfig.url` set to
  `https://<worker>.<your-subdomain>.workers.dev/v1/<set>/policy.json`.

Keep the repository private. The rules list what is never scanned
(`safe_regexes`), which is a hint for anyone who wants a secret to pass.

Rotate a token the same way as on the server: add the new hash, update the
cluster's Secret, wait for `status.remote.lastSyncTime` to move on, then
remove the old hash. To see what a draft hides before you merge it, run it
on a few lines with the CLI: `PII_CONFIG_FILE=rules/payments.json pii-shield < sample.log`.

What was tried here: the Worker's tests, the parser check on its example
rule set, and its local `wrangler dev` answering `200`, `401` and `/healthz`
for a hashed token. What was not tried: the deploy to Cloudflare, the
GitHub Action, and a cluster pulling from it.

## Organizations, sets, versions, tokens

An organization owns rule sets; a rule set is a line of versions. A version
is immutable: the rule set as JSON, a number from 1, an author, a time and
a comment. One version of a set is published, and that is the file the
clusters get. Rolling back is publishing an older version. A token belongs
to a set and does one job: a pull token (`psr_…`) reads the set's rules, a
report token (`pss_…`) sends the set's stats reports. Its value is shown
once at creation; the server stores a hash. Revoking a token is immediate.

The rule set is the SDK `init_config` JSON, the same file the sidecar reads
from `PII_CONFIG_FILE` and the operator renders into the policy ConfigMap:
`entropy_threshold`, `confidence_score`, `min_secret_length`,
`sensitive_keys`, `sensitive_key_patterns`, `custom_regexes`,
`safe_regexes`, `disable_bigram_check`, `adaptive_threshold`,
`entity_type_labels`. Every version is validated whole with the scanner's
own parser, so a set the server accepts is a set every sidecar accepts; a
`salt` or a `fail_policy` is refused, they are settings of the pod, not
rules. The served file carries `revision` set to the version number.

## The panel

Open the server's address in a browser. The panel is one page embedded in
the binary (no build step, no package manager) and it talks to the same API
`curl` does. Its screens: the rule sets of the organization; a set's rules
(keys, key patterns, custom and safe rules, thresholds) with a Validate
button; a preview of the draft or of the published version on pasted log
lines, run on the real scanner with a preview salt, so the markers show
what will be hidden while the hashes match no cluster; versions with
publish, roll back, a diff of two versions and the publish history; tokens;
the `PiiPolicy` snippet that connects a cluster; members; signing keys; and
the activity log; and the clusters' reports.

Sign-in is by magic link; there are no passwords. You enter your address,
a link arrives by mail, and the page it opens has one button that signs you
in. The link works once and for a quarter of an hour, and a mail scanner
that opens it spends nothing, because only the button does. The first
sign-in of a new address creates an organization for it (unless
`RULES_SIGNUP=invite`); members are added on the Members page by address
and get the same kind of link. An account belongs to one organization and
sees nothing of the others. The session is a cookie (`HttpOnly`, `Secure`,
`SameSite=Strict`, thirty days, stored hashed). Every request that changes
something must carry the `X-Requested-With` header and an `Origin` or
`Referer` of this host, which a cross-site form cannot send. Sign-in
requests are limited per client address and per e-mail address, link
attempts per client address; the limits live in the process's memory,
start over with it, and are counted per instance.

## Watching the server

**Pulls.** Each token counts its `policy.json` pulls per UTC day, new files
(`200`) and unchanged ones (`304`) apart, kept 90 days. The Tokens tab shows
today's pulls and the last seven days' next to the last pull's time and
address; `GET /api/orgs/{org}/sets/{set}/pulls?days=30` gives the daily
counts per token. A cluster pulls every `intervalSeconds` (300 by default),
so a day's pulls divided by 288 is about how many clusters use the token.

**Metrics.** With `--metrics-listen` the server serves Prometheus metrics on
that address: `piishield_rules_requests_total{route, code}`,
`piishield_rules_request_duration_seconds{route}`,
`piishield_rules_policy_pulls_total{result="new"|"not_modified"}`,
`piishield_rules_reports_received_total`, and the Go runtime and process
series. The route is the pattern (`GET /v1/{org}/{set}/policy.json`), never
an organization, a set or a token, so the series stay few.

**Access log.** On by default: one JSON line per request with the method,
path, route pattern, status, milliseconds, client address, and the token's
prefix or the caller (an address, `admin token`). No header, cookie, query
string or body is written, and no token value. `RULES_ACCESS_LOG=false`
turns it off; health checks are never logged.

## Activity log

Every change in an organization is an entry in its activity log: who made
it (an address, `admin token`, or `single-tenant, no sign-in`), what it
was, which object, when, and from which client address. The entries are
sign-up, sign-in and sign-out, invitations, new rule sets and versions,
publications (with the publication number and the signing key), refused
publications (unsigned, a bad signature, an unknown key), tokens issued and
revoked, signing keys added and revoked. No secret is written: a token
appears by its prefix only.

The log is append-only: the database refuses to change or delete an entry,
so it holds against a bug in the server too. It is kept for the life of the
database; back it up with the rest.

Pulls by clusters are not entries, since a cluster pulls every few minutes.
Each token keeps the time and client address of its last pull instead
(written at most once a minute), and the set's Tokens tab shows it, so a
token that a cluster no longer uses, or one used from an unexpected
address, stands out.

The **Activity** page shows the log, newest first. The API is
`GET /api/orgs/{org}/audit?limit=100&before=<id>`; the answer's `next` is
the `before` of the following page.

## Stats from clusters

A cluster can send back what its sidecars counted, so the set's
**Clusters** tab shows, per cluster: when it last reported, how many pods
report, which rule revision they run and whether the cluster has taken the
latest publication, how many lines went through, and how many values were
hidden by detector type (or, in audit mode, would have been). Counters
only: never a log line, a value or a hash.

It is off until a cluster turns it on:

1. On the **Tokens** tab issue a token of kind **sends stats reports**. It
   starts with `pss_` and can only send reports for this set; it cannot
   read the rules, and a pull token cannot send reports.
2. Put it into a Secret as the whole header value (`Bearer pss_…`) and add
   a `stats` block to the policy (the **Connect a cluster** tab shows it
   with this set's address):

   ```yaml
   spec:
     stats:
       url: https://rules.example.internal/v1/acme/payments/report
       clusterName: prod-eu
       headerSecretRef: { name: rules-stats-token, key: authorization }
   ```

3. Restart the application pods once, so their sidecars open the counters
   to the operator. The first report arrives after `intervalSeconds`
   (default five minutes).

The operator reads the counters inside the cluster and is the only one that
sends; how it counts is in the
[operator README](../operator/README.md#stats-channel-stats). The server
keeps reports for 90 days. A report is not an activity log entry, but the
report token shows its last use like any token.

## Signed publications

HTTPS and the token protect the way from the server to the cluster. A
signature protects against the server itself: a server that is taken over,
or a proxy or bucket in between, can serve any file, but it cannot sign
one, because the key is the publisher's and never reaches the server.

1. **Make a key.** On the **Signing keys** page give the key a name and
   press **Create key**. The browser makes an Ed25519 key, keeps the private
   half in its own storage where it cannot be copied out, and sends the
   public half to the server. Each person, and each browser, makes its own.
   From the first key on, the server refuses an unsigned publication in this
   organization.
2. **Publish as before.** The **publish** and **roll back** buttons now ask
   the server for the statement of the next publication, sign it in the
   browser and send the signature. The server checks it against the key and
   the stored file before it publishes, so it never serves a signature a
   cluster would refuse. The publish history shows which key signed what.
3. **Tell the cluster.** Copy the keys from the bottom of the Signing keys
   page into the policy:

   ```yaml
   spec:
     remoteConfig:
       url: https://rules.example.internal/v1/acme/payments/policy.json
       headerSecretRef: { name: rules-token, key: authorization }
       signature:
         publicKeys:
           - ed25519:gbR9pp6kubV6w0aRR9…   # alice, work laptop
   ```

   The operator then pulls `policy.json.sig` next to the file with the same
   token and accepts the file only if one of these keys signed it, for this
   set, with a publication number not lower than the last one it accepted.
   Anything else is refused, the last good copy stays, and the
   `RemoteSynced` condition says why (`SignatureMissing`,
   `SignatureInvalid`, `SignatureUntrusted`, `SignatureReplayed`).
   `status.remote.signedBy` and `status.remote.publication` say what was
   accepted.

What is signed is a short statement, not the file alone:

```text
pii-shield-policy-signature-v1
set: acme/payments
publication: 7
revision: 3
sha256: <hex SHA-256 of policy.json exactly as served>
```

The set stops one set's file from being served as another's. The
publication number grows with every publish, a rollback included, so an old
signed file cannot be replayed to a cluster that has seen a newer one.

A script or a CI job signs with any Ed25519 tool; with OpenSSL 3 or later:

```bash
openssl genpkey -algorithm ed25519 -out signing-key.pem       # once; keep it secret
PUB="ed25519:$(openssl pkey -in signing-key.pem -pubout -outform DER | tail -c 32 | base64)"
curl -X POST -H "$H" $B/api/orgs/acme/signing-keys -d "{\"name\": \"ci\", \"publicKey\": \"$PUB\"}"
# for each publish: sign the statement text exactly as the server returns it
curl -s -H "$H" "$B/api/orgs/acme/sets/payments/publish/statement?revision=3" > st.json
jq -j .text st.json > st.txt                                 # -j: no newline added
SIG=$(openssl pkeyutl -sign -inkey signing-key.pem -rawin -in st.txt | base64 | tr -d '\n')
curl -X POST -H "$H" $B/api/orgs/acme/sets/payments/publish \
  -d "{\"revision\": 3, \"publication\": $(jq .statement.publication st.json), \"keyId\": \"<key id from the first call>\", \"signature\": \"$SIG\"}"
```

If someone else published between the two calls, the publish answers `409`;
ask for the statement again. A lost browser key is revoked on the Signing
keys page and replaced by a new one; clusters keep trusting a key until it
is removed from their `publicKeys`, so remove it there too when it may have
leaked.

What a signature does not stop: a server that is taken over can still stop
answering, or keep serving the last signed file instead of a newer one.
The page that does the signing also comes from the server, so a server
that is taken over could serve a panel that signs something else the next
time someone publishes from it; for sets where that matters, publish from
a script with a key kept off the server's machine.

## The API

Everything the panel does is a JSON call under `/api/`, authenticated by
the session cookie, by `RULES_ADMIN_TOKEN` as a bearer token, or by nothing
on an open single-tenant server. The admin token sees every organization; a
session sees its own.

```bash
H="Authorization: Bearer $RULES_ADMIN_TOKEN"; B=https://rules.example.internal
curl -X POST -H "$H" $B/api/orgs -d '{"slug": "acme", "name": "ACME"}'
curl -X POST -H "$H" $B/api/orgs/acme/sets -d '{"slug": "payments"}'
curl -X POST -H "$H" $B/api/orgs/acme/sets/payments/validate \
  -d '{"content": {"sensitive_keys": ["password", "token", "geheim"]}}'
curl -X POST -H "$H" $B/api/orgs/acme/sets/payments/preview \
  -d '{"content": {"sensitive_keys": ["geheim"]}, "text": "login ok geheim=abcabcabc\nGET /health 200"}'
curl -X POST -H "$H" $B/api/orgs/acme/sets/payments/versions \
  -d '{"content": {"sensitive_keys": ["password", "token", "geheim"],
                   "custom_regexes": [{"name": "tx", "pattern": "^TX-\\d{6}$"}]},
       "author": "alice", "comment": "add the transaction id"}'
curl -X POST -H "$H" $B/api/orgs/acme/sets/payments/publish -d '{"revision": 1, "author": "alice"}'
curl -X POST -H "$H" $B/api/orgs/acme/sets/payments/tokens -d '{"name": "prod-eu cluster"}'
```

| Call | Answer |
| --- | --- |
| `GET /api/me` | Who you are: the mode (`admin`, `single-tenant`, `session`), address and organization. |
| `GET`, `POST /api/orgs` | Organizations (admin token only; a session sees its own). |
| `GET`, `POST /api/orgs/{org}/members` | Members; `POST` with `{"email": …}` invites one and mails the link. |
| `GET`, `POST /api/orgs/{org}/sets` | Rule sets of the organization. |
| `GET /api/orgs/{org}/sets/{set}` | The set, its versions, tokens and the policy path. |
| `GET`, `POST …/versions`, `GET …/versions/{rev}` | Versions; `POST` validates `content` whole and appends the next number; `422` names the scanner's reason. |
| `POST …/validate` | The checks of a version create without storing; `200` with the effective settings after defaults, or `422`. |
| `POST …/preview` | Up to 200 lines (`lines` or `text`) through the draft in `content`, or the published version without it; each line as `in`, `out`, `changed`. |
| `POST …/publish`, `GET …/publications` | Publish a revision (an older one is the rollback); the publish history. A signed publish adds `publication`, `keyId` and `signature`; once the organization has a signing key, it is required. |
| `GET …/publish/statement?revision=N` | The statement of the next publication of revision `N` and its exact `text` to sign. |
| `GET`, `POST /api/orgs/{org}/signing-keys`, `DELETE …/signing-keys/{id}` | Public signing keys; `POST` with `{"name": …, "publicKey": "ed25519:…"}`. |
| `POST /v1/{org}/{set}/report` | With a report token: one stats report (`pii-shield-stats-v1`, at most 64 KiB); `204`. |
| `GET …/clusters?hours=24` | Per cluster: the latest report and the sums over the last `hours` (up to 2160), with the set's published revision and latest publication. |
| `GET /v1/{org}/{set}/policy.json.sig` | With the pull token: the statement fields, `keyId` and `signature` of the publication the set serves; `404` when it is unsigned. |
| `GET`, `POST …/tokens`, `DELETE …/tokens/{id}` | Tokens; `POST` with `{"name": …, "kind": "pull" or "report"}` (default pull); the value is in the answer once. |
| `GET …/pulls?days=30` | The set's daily pull counts per token (`pulls`, `notModified`), up to 90 days. |
| `GET /api/orgs/{org}/audit` | The activity log, newest first; `limit` (default 100, at most 500) and `before` page through it. |
| `GET /healthz` | `ok`. |

A rule set may be up to 256 KiB, the same limit the operator applies to a
pulled file; a preview body may carry another 512 KiB of lines. A malformed
body is `400` with a reason, a missing or wrong token `401`, a set of
another organization `404`, a cross-site change `403`, a rate limit `429`
with `Retry-After`.

## Connect a cluster

Put the token into a Secret in the policy's namespace, as the whole
`Authorization` header value, and name it in `remoteConfig`
(operator `v3.0`+; the field is described in the
[operator README](../operator/README.md#central-rule-repository-remoteconfig)):

```yaml
apiVersion: v1
kind: Secret
metadata: { name: rules-token, namespace: payments }
stringData:
  authorization: "Bearer psr_…"        # the token value from the call above
---
apiVersion: core.pii-shield.io/v1alpha1
kind: PiiPolicy
metadata: { name: default, namespace: payments }
spec:
  injectionMode: file
  saltSecretKeyRef: { name: pii-shield-salt, key: salt }
  remoteConfig:
    url: https://rules.example.internal/v1/acme/payments/policy.json
    intervalSeconds: 300
    headerSecretRef: { name: rules-token, key: authorization }
```

The operator pulls `GET /v1/{org}/{set}/policy.json` every
`intervalSeconds` with `If-None-Match` set to the ETag of its last good
copy. The server answers `200` with the file, `ETag` and `Cache-Control:
no-cache`, or `304` when nothing changed. A missing, wrong or revoked token
is `401`; a token used on another set's path is `404`; a set with nothing
published is `404`; pulls past `--policy-rate` are `429` with
`Retry-After`. The operator validates the file the way the sidecar does,
lays the policy's own fields over it (a local field always wins), renders
the result into the policy's ConfigMap, and the sidecars reload it. When the
server is unreachable the last good copy stays in use and the policy's
`RemoteSynced` condition says why; the salt never comes from the server.

The panel's Connect tab shows this snippet with the set's own path filled
in. The server learns nothing about the cluster from a pull beyond the
token used and the time; that is what its log records.

## What was tried

The install steps above were run on 2026-12-15 on a Mac with Docker
Desktop, from the 3.0.0 image on `ghcr.io` and from the repository:

- The `docker run` of "Try it", with `RULES_ADMIN_TOKEN` set: the server
  starts, `/healthz` answers, a set is created through the API with the
  token, a version is published, a token pulls `policy.json`, a pull
  without a token is `401`, and preview hides a value. Removing the
  container and starting it again on the same volume keeps the data. The
  panel page loads, but every API call without the header is `401`.
- The same command without `RULES_ADMIN_TOKEN`: `/api/me` answers
  `single-tenant` with no header, and the log warns that the server is
  open.
- `go build` of the binary and the same calls against it.
- The deploy kit with `RULES_DOMAIN=localhost` and a local S3-compatible
  bucket: the stack starts, HTTPS answers, an organization is created with
  the admin token, and after `docker compose down` and removing the data
  volume the next `up` brings the organization back from the bucket. The
  kit also starts with no SMTP settings.

Not tried: a real domain and a certificate from Let's Encrypt, a real SMTP
server, Postgres, a cluster pulling from the server (the repository's
`tests/deployments/operator-rules-server` does that on kind; it was not run
for this page), signing keys.

## What it does not do yet

- **Alert.** The Clusters tab shows a cluster that is behind or reports
  errors, but nothing sends a message about it; alert on the operator's
  metrics in the cluster instead.
- **Sign in any other way.** Magic link by e-mail; no passwords, no OAuth.

The code is in [`rules/`](../rules/) with its own README for development.
