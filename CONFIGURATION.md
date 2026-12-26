# PII-Shield Configuration

PII-Shield is configured entirely via environment variables.

## Critical Security Variables

| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `PII_SALT` | Random byte string used for HMAC hashing. **MUST be >16 chars in production.** | **No (Recommended)** | Randomly generated on startup (but ephemeral) |
| `PII_REQUIRE_STRONG_SALT` | Reject startup when `PII_SALT` is explicitly set to fewer than 16 bytes. Recommended for production and compliance deployments. | No | `false` |

> [!WARNING]
> If `PII_SALT` is not set, PII-Shield generates a random salt on startup (the Node and Python SDKs do the same per instance when `salt` is not set). This means hashes will change every time the pod restarts, making it impossible to correlate logs across restarts. For production, **ALWAYS** set a persistent `PII_SALT`.

Set `PII_REQUIRE_STRONG_SALT=true` in production if you want startup to fail instead of only warning when a weak explicit salt is configured.

## Detection Tuning

| Variable | Description | Default |
|----------|-------------|---------|
| `PII_ENTROPY_THRESHOLD` | Shannon entropy threshold (3.0 - 8.0). Higher = fewer false positives, but might miss simple passwords. | `3.6` |
| `PII_DISABLE_ENTROPY` | Set to `true` to hide by rules only: a value is no longer hidden for looking random. See [Rules only](#rules-only). | `false` |
| `PII_CONFIDENCE_THRESHOLD` | Multiplier applied to the effective entropy threshold. Values above `1.2` also restrict credit-card (Luhn) matches to lines containing card context words (`card`, `cc`, `pan`, `visa`), and let long padded base64 blobs through instead of redacting them. | `1.0` |
| `PII_MIN_SECRET_LENGTH` | Minimum length of a string to be considered a candidate token. | `6` |
| `PII_SENSITIVE_KEYS` | Comma-separated list of keys to *always* redact values for (case-insensitive, substring match). **Replaces** the default list instead of extending it. Two exceptions to the substring match: a key that describes tokens instead of holding one (`prompt_tokens`, `max_tokens`, `token_type`), and a key where `auth`, `key`, `pass` or `sign` is only part of an ordinary word (`author`, `keyboard`, `bypass`, `assigned`). Neither is forced unless it is listed here by its full name; see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md). | `pass,secret,token,key,cvv,cvc,auth,sign,password,passwd,api_key,apikey,access_token,client_secret,aws_access_key_id,aws_secret_access_key,gcp_credentials,slack_token,密码,口令,密钥,令牌,パスワード` (the last five are the Chinese and Japanese words for password, passphrase, secret key, token and password) |
| `PII_SENSITIVE_KEY_PATTERNS` | Comma-separated list of regex patterns for key detection. Patterns are compiled as one case-insensitive regex and matched anywhere in the key, so anchor them yourself (`(^|_)name$`, `^x-secret-`). A key that matches names a secret outright, like `password`: a quoted value of any length after it is hidden (`{"first_name": "Al"}` under `(^|_)name$`), where a key that only contains a sensitive word (`author`, `keywords`) keeps a value shorter than `PII_MIN_SECRET_LENGTH` made of letters. | (empty) |

> **Strict numeric parsing:** an invalid value in `PII_ENTROPY_THRESHOLD`, `PII_CONFIDENCE_THRESHOLD`, or `PII_BIGRAM_DEFAULT_SCORE` — including trailing junk like `3.6junk` — is rejected with a startup `WARNING` and the default is kept. Earlier versions silently applied the numeric prefix of such values.

> [!NOTE]
> **A card number needs a real issuer, not just a checksum.** The card detector accepts a 13–19 digit run only when it passes Luhn **and** starts with an issuer prefix at a length that issuer uses: Visa (4; 13/16/19), Mastercard (51–55, 2221–2720; 16), American Express (34, 37; 15), Discover (6011, 65, 644–649, 622126–622925; 16/19), JCB (3528–3589; 16–19), Diners Club (300–305, 36, 38–39; 14–19) and UnionPay (62; 16–19). Luhn alone accepts one random digit string in ten, and up to 2.2.4 every 13-digit millisecond timestamp in a web-server log had that chance of being hidden and labelled a card — on a 300k-line access log all 374 "cards" the checksum found were timestamps. A number that fails the issuer check is no longer treated as a card; it may still be redacted by entropy, in which case it carries the `entropy` label rather than `card`. Maestro is deliberately not in the list: its range (50, 56–69, 12–19 digits) would admit most of the numeric IDs the check exists to reject. The `PII_CONFIDENCE_THRESHOLD > 1.2` card-context rule above applies on top of this.

> [!NOTE]
> **Telephone numbers are hidden by shape, not by score.** A phone is digits only, so entropy never reaches the threshold and `mobile=09122654130` or `"wa_id": "4917412345678"` passed in the clear up to 2.2.6. Three shapes are recognised, in text, in JSON and logfmt values and in URL parameters: international with a leading `+` (8-15 digits in all, compact or in groups such as `+49 170 1234567` and `+1 (555) 234-5678`); North American 3-3-4 with a parenthesised area code or a uniform `-` or `.` separator (`(555) 234-5678`, `555-234-5678`), area code and exchange starting with 2-9; and 7-15 digits, grouped or not, as the value of a key whose last word names a phone (`phone`, `phone_number`, `mobile`, `tel`, `telephone`, `msisdn`, `cell`, `fax`, `whatsapp`, `wa_id`, `contact_number`). A bare digit run with none of these — a timestamp, an order id, a phone written without its `+` under a key such as `from` — is not a phone. Where a phone also passes the card check (a 13-digit `+49...` number is a 13-digit Visa by Luhn one time in ten) it is labelled `phone`. `PII_SAFE_REGEX_LIST` applies, and a custom rule that matches the number keeps its own name.

> **Identity numbers are hidden by their key.** A national id, a social security number or a passport number is digits only, like a phone, and no checksum tells it from a timestamp or an order id. 6 to 15 digits, compact or in groups (`078-05-1120`, `123.456.789-09`), are hidden as the value of a key whose last words name an identity document: `idNumber`, `id_number`, `childIdNumber`, `national_id`, `tax_id`, `citizenId`, `identity_number`, `ssn`, `social_security_number`, `passport`, `passport_number`, `cpf`, `dni`, `nin`, `tin`, `aadhaar`, `teudat_zehut`, and a patient's medical record number under `mrn`, `patient_mrn`, `medical_record_number`, `medicalRecordNo` (`Searching by MRN: 1136893801` passed up to 2.2.8). This works in text, in JSON and logfmt values and in URL parameters. A record id (`id`, `user_id`, `order_id`, `order_id_number`) and a key that only starts with such words (`ssn_verified`, `id_number_type`) are left alone. `PII_SAFE_REGEX_LIST` applies, and a custom rule that matches the number keeps its own name.

> **Dates of birth are hidden by their key.** A date of birth is a date, and nothing about its shape tells `DOB=1986-12-01` from `created_at=1986-12-01`, so up to 2.2.8 `Patient data: gender=0, DOB=1986-12-01` passed in the clear. A calendar date is hidden as the value of a key whose words say date of birth: `dob`, `DOB`, `patient_dob`, `birth_date`, `birthDate`, `date_of_birth`, `dateOfBirth`, `birthday`, `born`. Three date shapes are read: ISO order with `-`, `/` or `.` (`1986-12-01`, `1986/12/01`), optionally followed by a time (`1986-12-01T00:00:00Z`, `1986-12-01 12:00:00`); and day-month-year or month-day-year with a one- or two-digit day and month and a four-digit year, joined by the same `/`, `.` or `-` (`01/12/1986`, `12/01/1986`, `1.12.1986`, `12-01-1986`). The year must be 1900-2099, the month 1-12, the day 1-31. This works in text, in JSON and logfmt values and in URL parameters (`?dob=1986-12-01`). Marker label `dob`. A date under any other key (`created_at`, `expires`, `start_date`, `date`), a timestamp with no key (the log prefix), a two-digit year (`11/07/87`), a date written in words (`11 July 1987`) and a key that only starts with a birth word (`dob_verified`, `birth_date_format`) are left alone. `PII_SAFE_REGEX_LIST` applies, and a custom rule that matches the date keeps its own name.

> **One-time codes are hidden by their key.** An OTP, a TOTP, an SMS verification or a password-reset code is digits only, so `{"newPassword": "…", "otp": "928283"}` hid the password and kept the code. 4 to 8 digits, compact or in two groups (`123-456`), are hidden as the value of a key whose last word names a one-time code: `otp`, `totp`, `hotp`, `passcode`, `otp_code`, `otpCode`, `one_time_code`, `verification_code`, `confirmation_code`, `mfa_code`, `2fa_code`, `reset_code`, `recovery_code`, `activation_code`, `login_code`, `auth_code`, `security_code`, `sms_code`. This works in text, in JSON and logfmt values and in URL parameters (`?otp=928283`). Marker label `key`. Digits under `code` alone and under a status, country or postal code key (`code=200`, `status_code`, `country_code`, `zip_code`, `pin_code`), a key that only starts with such a word (`otp_attempts`, `otp_ttl`, `code_verifier`) and a code in prose with no key in front of it (`Entering TOTP authentication code: 235342`) are left alone. `PII_SAFE_REGEX_LIST` applies, and a custom rule that matches the code keeps its own name.

> [!WARNING]
> **Base64 payloads are redacted by default.** A token longer than 64 characters that ends in `=` padding and holds nothing but base64 characters is treated as a payload and hidden. Up to 2.2.4 it was skipped, so encoded tokens, keys and documents passed through in the clear. If your logs carry benign base64 — thumbnails, protobuf frames, tracing payloads — those lines are now redacted too; framing around the blob is kept, so `src=data:image/png;base64,<blob>` keeps its prefix and loses only the payload. Set `PII_CONFIDENCE_THRESHOLD` above `1.2` to restore the old pass-through. A blob under a sensitive key was already redacted and is unaffected either way.

### Rules only

With `PII_DISABLE_ENTROPY=true` every hidden value has a reason you can name. These still hide a value:

- your custom rules (`PII_CUSTOM_REGEX_LIST`);
- a sensitive key in front of it: `password=`, `"api_key": "…"`, `Authorization:`, a password in a URL, a Kubernetes `name`/`value` pair;
- a known format: the issuer formats (AWS, Google, GitHub, Slack, Stripe, Telegram, JWT), also inside a URL or a longer word, and the body of a PEM private key;
- cards, telephone numbers, e-mail addresses, and identity numbers, dates of birth and one-time codes under their keys.

Nothing else is hidden. `session 8Kd02mQxZ7pLw4Rt started`, `x="8Kd02mQxZ7pLw4Rt"`, `curl -u lena:8Kd02mQxZ7pLw4Rt`, a random segment of a URL path and a long base64 payload are written as they are. `PII_ENTROPY_THRESHOLD`, `PII_ADAPTIVE_THRESHOLD` and the bigram settings no longer decide whether a value is hidden. Before you turn it on, add a key pattern or a custom rule for every secret format of your own, and compare both modes on real lines with `PII_MODE=audit`.

## Advanced Features

| Variable | Description | Default |
|----------|-------------|---------|
| `PII_ADAPTIVE_THRESHOLD` | Enable statistical learning. Scanner adjusts threshold based on traffic baseline. | `false` |
| `PII_ADAPTIVE_SAMPLES` | Number of samples to collect before activating adaptive mode. | `100` |
| `PII_DISABLE_BIGRAM_CHECK` | Disable English bigram validation. Set to `true` for non-English logs. | `false` |
| `PII_BIGRAM_DEFAULT_SCORE` | Log-probability score for unknown bigrams. Only pairs of adjacent ASCII characters are scored, so text in a non-Latin script gets no bigram adjustment at all and this value cannot push it towards redaction. | `-7.0` |
| `PII_ENTITY_TYPE_LABELS` | Emit `[HIDDEN:<type>:<hash>]` instead of `[HIDDEN:<hash>]`, where `<type>` names the detector that fired: `card` (Luhn checksum plus a real issuer prefix and length), `key` (sensitive key, a session id of 10 or more digits under a cookie or session key such as `Cookie`, `JSESSIONID`, `session_id`, or a one-time code of 4 to 8 digits under a key such as `otp`, `otp_code`, `verification_code`, `mfa_code`, see the note below), `context` (context keyword), `url` (URL parameter entropy), `regex` (unnamed custom rule), `entropy` (plain entropy), `phone` (a telephone number found by its shape or its key, see the note below), `id-number` (digits under a key that names an identity document or a patient record number, see the note below), `dob` (a calendar date under a key that names a date of birth, see the note below), and the issuer-format detectors `aws-key`, `gcp-key`, `github-token`, `slack-token`, `stripe-key`, `jwt`, `telegram-bot-token`, plus `private-key` for a PEM private-key framing line. Named custom rules keep their own name as the label. The hash is unchanged, so enabling the flag does not break tag correlation. Accepts `1`/`true`/`yes`/`y`/`on`. | `false` |

## Policy File (rules without a restart)

| Variable | Description | Default |
|----------|-------------|---------|
| `PII_CONFIG_FILE` | Path to a JSON policy file with the scanner rules, in the same format the SDKs pass to `init_config`: `entropy_threshold`, `confidence_score`, `min_secret_length`, `sensitive_keys`, `sensitive_key_patterns`, `custom_regexes`, `safe_regexes`, `disable_entropy`, `disable_bigram_check`, `adaptive_threshold`, `entity_type_labels`, plus an informational `revision`. The file is read before the first line and re-read whenever it changes, and the new rules apply to the next line without a restart, so a ConfigMap mounted into the pod (or a rule server, see the operator docs) can change the rules of a running sidecar. A file that is missing is logged once and waited for; the scanner runs on the environment meanwhile. | _(unset)_ |
| `PII_CONFIG_RELOAD_SECONDS` | How often the file is checked for a change (its modification time and size; the kubelet's atomic ConfigMap update is seen as a change). `0` reads the file once at start and never again. Invalid values fall back to the default. | `10` |

Three rules keep the file from surprising a running process:

- **The environment wins.** Every `PII_*` variable that is set is laid over the file on every load, so an operator can pin a threshold or the sensitive-key list in the pod spec and no file can move it. A variable that is unset leaves the file's value in place.
- **The salt never comes from the file.** `salt` in the file is ignored with a warning, as is `fail_policy`; both are settings of the process, not rules, and stay with `PII_SALT` and `PII_FAIL_POLICY`. The salt chosen at start is kept across reloads, so the tags of a running process do not change because the rules did.
- **A bad file is rejected whole.** Unlike the environment variables, which warn and skip a bad entry, invalid JSON, an invalid or empty pattern, a rule name that holds a line break, or a value out of range rejects the whole file: the previous rules stay in force, the rejection is logged, and `piishield_config_reload_errors_total` goes up. A file larger than 4 MiB is rejected unread.

With `PII_METRICS_ENABLED=true` the sidecar also exports `piishield_config_reloads_total` (loads applied, the first included) `piishield_config_last_reload_timestamp_seconds` (Unix time of the last applied load, `0` until the first) and `piishield_config_revision_info{revision}` (`1` for the revision of the file in force, one series at a time). Each applied load is logged with the file's `revision`.

## Audit mode (dry run)

| Variable | Description | Default |
|----------|-------------|---------|
| `PII_MODE` | `redact` sanitizes the stream. `audit` is the dry run: every line goes through the scanner, but the line written out is the original, byte for byte, and what would have been redacted is only counted, so a team can run the sidecar on real traffic for a while and look at the numbers before turning redaction on. Invalid values fall back to `redact` with a warning. | `redact` |

What audit mode counts, with `PII_METRICS_ENABLED=true`: `piishield_audit_lines_total{result}` (`clean` or `would_redact`, one per line; both series exist from the start, at zero, so a sidecar that sees no lines is visible as a rate of zero), `piishield_audit_findings_total{type}` (one per redaction the scanner would have made, with the same bounded `type` label as `piishield_redaction_events_total`, which stays at zero in audit mode because nothing is redacted), and the gauge `piishield_audit_mode`, `1` while the mode is on. With `PII_STATS_LOG_INTERVAL` the summary line reads `PII-Shield audit: 1,240 would-be redactions (…) in 310 of 12,345 lines (2.5%) / 5.2 MB processed; nothing was changed`. The counters hold the fact of a finding and its detector, never the value: audit mode does not record the secrets it saw, and there is no way to list them.

Audit mode never drops a line: a scanner panic passes the line through and a line longer than the buffer produces the `WARN` marker whatever `PII_FAIL_POLICY` says. In file mode the sidecar reads a file the application writes and cannot block the application; in pipe and stdin modes the sidecar is still in the stream's path, audit or not. The mode is read once at start, so leaving audit mode is a restart with `PII_MODE` unset.

## Runtime Failure Policy

| Variable | Description | Default |
|----------|-------------|---------|
| `PII_FAIL_POLICY` | Controls behavior when line processing fails. Use `open` to keep log flow alive where possible, or `closed` to emit drop markers instead of raw lines. | `open` |

See `docs/sidecar-failure-modes.md` for production failure-mode guidance.

## Output

| Variable | Description | Default |
|----------|-------------|---------|
| `PII_OUTPUT_FLUSH_INTERVAL` | Sanitized lines are collected in a 64 KiB buffer and written out when it fills, every this Go duration (e.g. `50ms`, `1s`), right after a `[PII_SHIELD_DROP: …]` or `[PII_SHIELD_WARN: …]` marker, and on shutdown. Set to `0` to write every line as soon as it is sanitized (one `write` per line, 15–25% slower on a busy stream). Invalid values fall back to the default. | `50ms` |

## Several cores

| Variable | Description | Default |
|----------|-------------|---------|
| `PII_WORKERS` | How many lines the CLI and the sidecar sanitize at the same time: a number, or `auto` for one per CPU the process may use. The output is the same for every value, in the same order. An invalid value is logged and `1` is used; the maximum is `256`. Read once at start. | `1` |

Set it when one core is not enough for your logs **and** the process may use more than one. 813,000 lines (72 MiB) through stdin in a container, median of 3 runs on an Apple silicon Mac:

| CPU limit | `1` (default) | `2` | `4` | `auto` |
|-----------|---------------|-----|-----|--------|
| 0.25 (chart default) | 57.4 s | 65.2 s | 64.8 s | 65.7 s |
| 1 | 4.7 s | 4.7 s | 4.7 s | 4.7 s |
| 1.5 | 4.7 s | 3.1 s | 3.2 s | 3.2 s |
| 2 | 4.7 s | 2.4 s | 2.4 s | 2.4 s |
| 4 | 4.7 s | 2.5 s | 1.5 s | 1.5 s |

- **Limit of one core or less:** leave it unset. There is nothing to gain, and at 0.25 of a core workers were about 13% slower. `auto` does not protect you here: under a small limit it still starts two workers on a machine with several cores.
- **Limit above one core, reading stdin:** use the limit rounded up, or `auto`.
- **Reading a log file (`--watch-file`):** use `2`. The same lines took 7.4 s with one worker, 3.0 s with two and 4.4 s with four (on the Mac itself, no CPU limit): the file is read by one thread, and more workers wait for it.
- **No limit, next to an application:** use a small number, not `auto`. `auto` counts every core of the node, and the sidecar would compete with the application for them. The CPU time spent per line does not go down, it is only spread over more cores.

> [!WARNING]
> **Very long lines need more memory.** Ordinary lines add a few MiB (20 MiB with one worker, 26 MiB with four). But the queues hold whole lines, and a line can be up to 10 MiB: with 9 MB lines in a row the peak was 94 MiB with one worker, 300 MiB with two and 446 MiB with four. If your logs may hold such lines, raise the memory limit or leave `PII_WORKERS` unset. The chart's default limit is 30Mi.

`PII_WORKERS` is ignored, with a log line, when `PII_ADAPTIVE_THRESHOLD=true`, because that mode learns from lines in the order they arrive. Do not turn `adaptive_threshold` on later through `PII_CONFIG_FILE` while workers are running: that is not detected.

It is an environment variable only: the Helm charts and `PiiPolicy` have no field for it, so a sidecar injected by the operator always runs with one worker. The Node and Python SDKs and the Go library are not affected.

## Observability

| Variable | Description | Default |
|----------|-------------|---------|
| `PII_METRICS_ENABLED` | Expose a Prometheus `/metrics` endpoint and a `/healthz` probe. The `piishield_redaction_events_total` counter carries a `type` label bounded to `entropy`, `regex`, `luhn`, `signature`, `key` and `unknown`; `signature` counts the built-in issuer-prefix detectors (AWS, Google, GitHub, Slack, Stripe, JWT, Bearer, PEM private keys) telephone numbers found by shape and identity numbers found by their key; `key` counts values hidden for where they sit, without a score: under a sensitive key (`PII_SENSITIVE_KEYS`, `PII_SENSITIVE_KEY_PATTERNS` or the built-in list), after an auth scheme such as `Basic`, or as the password of a URL. Up to 2.3.1 those were counted as `entropy`. In audit mode (`PII_MODE=audit`) the findings go to `piishield_audit_findings_total{type}` and `piishield_audit_lines_total{result}` instead. | `false` |
| `PII_METRICS_PORT` | Port for the metrics/health server (1–65535). | `9090` |
| `PII_STATS_LOG_INTERVAL` | When set to a positive Go duration (e.g. `1h`, `30m`), log a periodic aggregated redaction summary — counts of high-entropy secrets, pattern matches, card numbers, signatures and sensitive-key values, plus lines and bytes processed — and a final summary on shutdown. Empty or invalid disables it. Independent of `PII_METRICS_ENABLED`. | _(disabled)_ |

The stats summary is a single log line per interval, e.g.
`PII-Shield stats: 1,240 redactions (612 high-entropy secrets, 297 pattern matches, 43 card numbers, 0 signatures, 288 sensitive-key values) across 12,345 lines / 5.2 MB processed`; `signatures` are the built-in issuer-prefix detectors, `sensitive-key values` the `key` type of the metric above.

## Value-Based Regex Redaction (Deterministic)

| Variable | Description |
|----------|-------------|
| `PII_CUSTOM_REGEX_LIST` | JSON array of regex objects to enforce redaction regardless of entropy. Supports named placeholders. |

> [!WARNING]
> **Invalid input is skipped, not fatal:** malformed JSON in `PII_CUSTOM_REGEX_LIST` or `PII_SAFE_REGEX_LIST` disables that list, and an invalid regex pattern, or a rule `name` that holds a line break (the name is written into every `[HIDDEN:<name>:<hash>]` marker, so it would split each redacted line in two), disables that rule only — each with a startup `WARNING` on stderr, while scanning continues with the remaining rules. The same per-rule skip applies to `custom_regexes` / `safe_regexes` passed through the Node and Python SDKs (before 2.2.4 the SDK path dropped the whole list on the first invalid rule). A skipped **custom** rule means its matches are no longer force-redacted, and a skipped **safe** rule means its matches lose their whitelist protection — so still validate patterns before rollout and watch startup logs. (Earlier versions terminated the process at startup instead, which showed up as a crash loop in a sidecar.)

### Example

```bash
export PII_CUSTOM_REGEX_LIST='[{"pattern": "^[0-9a-fA-F-]{36}$", "name": "UUID"}, {"pattern": "^TX-\\d{5}$", "name": "TX"}]'
```

> [!TIP]
> **Priority:** Custom regexes are checked **before** entropy but **after** static safety whitelists. The built-in static whitelists cover URLs, file paths and file names with an extension (`report.csv`, `src/main.go`), timestamps, UUIDs, full 40-character git hashes, abbreviated ones (7–40 hex characters) under a commit or sha key such as `git_sha=`, `commit_id=` or `"commit":`, `abc1234..def5678` hash ranges, 32- or 16-character hex ids under a trace, span or request id key (`trace_id=`, `"traceId":`, `X-Request-Id:`), MongoDB ObjectIDs, SSH public keys (the `ssh-…` algorithm name and a body that decodes to a known SSH algorithm — a base64 blob that merely starts with `AAAA` is scored normally), plain decimal numbers, and whole `git diff` header lines (`diff --git`, `--- a/`, `+++ b/`, `rename`/`copy from|to`, `Binary files`); diff body lines are scanned normally. On a diff body line the leading `+` / `-` marker is treated as framing rather than data: it is emitted verbatim and the rest of the line is scored on its own, so `+report.csv` scores like `report.csv`. A trace id is the exception to this order: a custom rule that matches it is checked first. Use this to catch structured data like UUIDs or specific IDs that the entropy scanner might miss or consider "safe".
> **Token length:** Every token is checked, however short. Up to 2.2.4 custom rules were skipped on tokens shorter than 5 characters and safe rules on tokens shorter than 3, so a rule like `^[A-Z]{4}$` or `^ok$` could never fire; both gates are gone. Scanning with no rules configured is byte-identical and costs nothing; with rules configured a real access log runs about 3% slower.
>
> **Upgrading:** a rule that was silently dormant now matches. Re-check short anchored patterns against a sample of your own logs before rolling out — on a 300k-line access log a `^[A-Z]{4}$` rule went from zero matches to 9,323, because `HEAD` is a four-letter uppercase token.

> [!NOTE]
> **Optimized Performance:** PII-Shield uses a combined O(1) regex engine. You can define multiple custom rules (10+) with minimal performance impact.

> [!WARNING]
> **Per-Token Matching:** The regex is applied to individual tokens (words/strings separated by spaces, `=`, `:`).
> Patterns containing spaces (e.g., Credit Cards `4111 1234...`) **will not work** because the scanner splits them into multiple tokens before checking the regex.


## Safe Regex Whitelist (Bypass)

| Variable | Description |
|----------|-------------|
| `PII_SAFE_REGEX_LIST` | JSON array of regex objects to **ignore** during scanning. Matches are returned as-is. |

### Example

```bash
export PII_SAFE_REGEX_LIST='[{"pattern": "^SAFE-[0-9]{4}$", "name": "SafePrefix"}]'
```

> [!IMPORTANT]
> **Top Priority:** Whitelisted patterns are checked **first**. If a token matches a safe regex, it bypasses all other checks (Custom Regex, Entropy, etc.).


## Example (Kubernetes)

> [!NOTE]
> When the sidecar is injected by the PII-Shield operator, do not set these
> variables by hand — declare them in a `PiiPolicy` object instead. See
> [Scanner Configuration via PiiPolicy](operator/README.md#scanner-configuration-via-piipolicy)
> for the field mapping and the effective precedence rules.

Here is a production-ready configuration using `secretKeyRef` for the salt and defining regex rules.

```yaml
env:
  # 1. Determinism: Load Salt from a K8s Secret (Recommended)
  - name: PII_SALT
    valueFrom:
      secretKeyRef:
        name: pii-shield-secrets
        key: salt

  # 2. Tuning: Adjust Sensitivity
  - name: PII_ENTROPY_THRESHOLD
    value: "4.2"
  
  # 3. Whitelist: Explicitly allow safe patterns (e.g. Git SHA)
  # Note: Use single quotes '' for the value to avoid YAML escaping issues with JSON
  - name: PII_SAFE_REGEX_LIST
    value: '[{"pattern": "^[a-f0-9]{7}$", "name": "GitShortSHA"}]'

  # 4. Custom Redaction: Block specific patterns (e.g. internal IDs)
  - name: PII_CUSTOM_REGEX_LIST
    value: '[{"pattern": "^INTERNAL-[0-9]+$", "name": "InternalID"}]'
```
