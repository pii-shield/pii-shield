# @aragossa/pii-shield-wasi

PII redaction scanner powered by the core Go engine compiled to WebAssembly (WASI). It runs **in-process** — no network hop — using hybrid heuristic and entropy-based detection.

## Installation

```bash
npm install @aragossa/pii-shield-wasi
```

## Usage

```javascript
const { PiiShield } = require('@aragossa/pii-shield-wasi');

// Initialize the scanner with optional configuration overrides
const shield = await PiiShield.create({
    entropyThreshold: 4.0,
    confidenceScore: 0.8
});

const text = "Connecting to DB with api_key: aB3$xyz890LmnopQ";
const redactedText = shield.redact(text);

console.log(redactedText);
// Output will have the high entropy token redacted
```

`redact()` accepts multi-line text. Each line is scanned independently and `\n` / `\r\n` endings are preserved, so the output has exactly as many lines as the input (the same contract the CLI gives stdin).

## Configuration

`PiiShield.create(config)` accepts these overrides. Any field left unset keeps
the core scanner default, so redaction matches the CLI for the same config.

| Option | Type | Description |
|--------|------|-------------|
| `entropyThreshold` | number | Shannon entropy cut-off for candidate tokens. |
| `confidenceScore` | number | Hybrid-validation confidence threshold. |
| `salt` | string | HMAC salt for the `[HIDDEN:xxxxxx]` tags. Treat it as a secret: anyone who has it can compute the tag of a guessed value. If unset, each instance draws a random salt, so tags match only within that instance; set the same salt in every process that must produce matching tags. |
| `minSecretLength` | number | Minimum candidate token length before entropy checks apply. |
| `sensitiveKeys` | string[] | Key names whose values are always redacted (case-insensitive). Replaces the defaults. |
| `disableEntropy` | boolean | Hide by rules only: custom regexes, sensitive keys and known formats. A value is no longer hidden for looking random (equivalent to `PII_DISABLE_ENTROPY`). Off by default. |
| `disableBigramCheck` | boolean | Disable English bigram analysis (useful for non-English logs). |
| `adaptiveThreshold` | boolean | Enable the **experimental** statistical adaptive-threshold mode. |
| `entityTypeLabels` | boolean | Emit `[HIDDEN:<type>:<hash>]` markers, where `<type>` names the detector that fired: `card`, `key`, `context`, `url`, `regex`, `entropy`, or one of the issuer-format detectors `aws-key`, `gcp-key`, `github-token`, `slack-token`, `stripe-key`, `jwt`, `telegram-bot-token`, and `private-key` (a PEM private-key framing line). A named custom rule uses its own name. Off by default; the hash is unchanged. |
| `sensitiveKeyPatterns` | string[] | Regex patterns matched against key names (equivalent to `PII_SENSITIVE_KEY_PATTERNS`). |
| `customRegexes` | `{pattern, name}[]` | Rules forcing redaction of matching tokens (equivalent to `PII_CUSTOM_REGEX_LIST`). |
| `safeRegexes` | `{pattern, name}[]` | Whitelist rules exempting matching tokens (equivalent to `PII_SAFE_REGEX_LIST`). |
| `failPolicy` | `"open"` \| `"closed"` | On an internal error, `open` returns the input unchanged; `closed` returns a drop marker. Handled in this wrapper. |

### Invalid regex handling

A bad pattern can never terminate your Node process. An invalid
`customRegexes` or `safeRegexes` entry is **skipped and the rest of the list is
applied**; each skipped rule is reported with a `WARNING` on stderr. (Before
version 2.2.4 one invalid entry silently dropped the *whole* list, so a single
stray bracket switched off every rule in it.) An invalid `sensitiveKeyPatterns`
entry disables that pattern list with a warning. The CLI behaves the same way
for its environment-variable lists. Validate patterns before rollout if you need
strictness — a skipped custom rule means its matches are no longer force-redacted.

## Features

- **In-process**: runs the Go WASM binary inside Node.js — no network hop by construction.
- **Low-allocation hot path**: the scan loop is optimized to reduce garbage-collection overhead during large log streaming.
- **Hybrid scoring**: combines static whitelists, regex heuristics, and Shannon entropy, which helps avoid false positives on structured values like UUIDs and IPv6 addresses.
