package scanner

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"log"
	"math"
	"math/bits"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// Config holds scanner configuration parameters.
type Config struct {
	EntropyThreshold        float64
	ConfidenceThreshold     float64 // Hybrid validation confidence
	MinSecretLength         int
	Salt                    []byte
	SensitiveKeys           []string
	DisableBigramCheck      bool     // Disable English bigram analysis for non-English logs
	BigramDefaultScore      float64  // Default score for unknown bigrams
	AdaptiveThreshold       bool     // Enable statistical adaptive threshold mode
	SensitiveKeyPatterns    []string // Regex patterns for sensitive key detection (stored as strings)
	AdaptiveBaselineSamples int      // Number of samples for adaptive baseline
	EntityTypeLabels        bool     // Emit [HIDDEN:<type>:<hash>] instead of [HIDDEN:<hash>]
	CustomRegexes           []CustomRegexRule
	SafeRegexes             []CustomRegexRule
	DisableEntropy          bool           // Hide by rules only: custom regexes, sensitive keys, known formats; see rulesonly.go
	CombinedCustomRegex     *regexp.Regexp // Optimized "Mega-Regex" (O(1) match)
	CustomRegexNames        []string       // Names corresponding to CombinedCustomRegex submatches
}

// CustomRegexConfig is the DTO for JSON unmarshalling from environment variables.
type CustomRegexConfig struct {
	Pattern string `json:"pattern"`
	Name    string `json:"name"`
}

// CustomRegexRule holds the compiled regex and its name for runtime use.
type CustomRegexRule struct {
	Regexp *regexp.Regexp
	Name   string
}

// configState is the immutable snapshot of everything the scanner reads on the
// hot path. UpdateConfig publishes a fresh one atomically; readers load the
// pointer with cfgState(), so a config swap can never race with an in-flight
// ScanAndRedact call (a reader sees either the whole old snapshot or the whole
// new one, never a torn mix).
type configState struct {
	config         Config
	sensitiveRegex *regexp.Regexp // compiled sensitive-key patterns, may be nil
	hmacPool       *sync.Pool     // HMAC hashers keyed by config.Salt
	// keyMatcher finds a config.SensitiveKeys entry inside a key in one
	// pass; see keymatcher.go.
	keyMatcher *keyMatcher
	// bigrams is EnglishBigramFreqs as a table with this config's default
	// score filled in; see bigrams.go.
	bigrams *bigramTable
	// plainTokens turns the fast path of passPlainToken on.
	plainTokens bool
}

// activeConfig holds the currently published *configState.
var activeConfig atomic.Pointer[configState]

// cfgState returns the currently published configuration snapshot.
func cfgState() *configState { return activeConfig.Load() }

var (
	// UUID regex to skip false positive entropy unless forced
	logTable [256]float64

	// sepTable marks scanSegment's ASCII separator set " \t,;[]{}()<>"; the
	// CJK and full-width brackets are checked in isSepRune.
	sepTable [utf8.RuneSelf]bool
	// innerByte marks the ASCII bytes that scanSegmentFrom steps over.
	innerByte [256]bool

	bufferPool = sync.Pool{
		New: func() interface{} {
			return new(strings.Builder)
		},
	}

	// RedactionCallback is triggered whenever a string is redacted.
	// The strategy is one of "entropy", "regex", "luhn", "signature" (the
	// issuer-format detectors and PEM private-key framing lines) or "key" (a
	// value hidden unscored because of where it sits: under a sensitive key,
	// after an auth scheme, as the password of a URL).
	RedactionCallback func(strategy string)

	// ContextKeywords trigger lower entropy thresholds for subsequent tokens
	ContextKeywords = map[string]bool{
		"error": true, "failed": true, "exception": true, "invalid": true,
		"fatal": true, "panic": true, "warning": true, "bad": true,
		"denied": true, "unauthorized": true, "broken": true,
		"password": true, "secret": true, "token": true, "key": true, "auth": true,
	}

	// DefaultEntropyThreshold is the Shannon entropy threshold for high-entropy strings.
	// Lowered from 3.8 to 3.6 to catch shorter random alphanumeric strings.
	DefaultEntropyThreshold = 3.6

	DefaultMinSecretLength = 6
	MaxMinSecretLength     = 1024

	// maxTokenRecursionDepth bounds the mutual recursion between
	// processTokenLogic, processEqualPair/processColonPair, and
	// scanSegment/scanLine. Untrusted input like a 2MB "a=a=a=...b" chain
	// otherwise recurses once per '=' (measured: 53.5s wall, 779MB RSS for
	// one line). Past the limit the remainder is scored as one opaque token,
	// which keeps normal entropy-based redaction (fail-safe).
	maxTokenRecursionDepth = 32
)

func init() {
	// defaults. UpdateConfig builds every piece of derived state (sensitive key
	// regex, HMAC pool), so the CLI/env, Go API, and WASM/SDK entrypoints all go
	// through one path and stay in parity.
	UpdateConfig(loadConfig())

	for i := 1; i < 256; i++ {
		logTable[i] = math.Log2(float64(i))
	}

	for _, c := range []byte(" \t,;[]{}()<>") {
		sepTable[c] = true
	}
	for c := range sepTable {
		innerByte[c] = !sepTable[c]
	}
	// The bytes that scanSegmentFrom looks at outside quotes besides these.
	for _, c := range []byte("'\"\\&\n") {
		innerByte[c] = false
	}
}

// fullWidthColon is U+FF1A, the key separator of Chinese and Japanese text.
const fullWidthColon = "\uFF1A"

// isSepRune reports whether r is one of scanSegment's token separators:
// " \t,;[]{}()<>", and the CJK and full-width brackets that Chinese and
// Japanese logs use the same way (【acct_1】, 「user」, （id）). Without them
// a label in such brackets was one token with the brackets in it, and the
// three-byte brackets lifted a plain id like acct_1 over the threshold, so
// the account label at the start of every line was hidden.
func isSepRune(r rune) bool {
	if r < utf8.RuneSelf {
		return r >= 0 && sepTable[r]
	}
	switch r {
	case '【', '】', '「', '」', '『', '』', '〔', '〕', '〈', '〉', '《', '》', '〖', '〗',
		'（', '）', '［', '］', '｛', '｝':
		return true
	}
	return false
}

// hasNonASCII reports whether s has a byte outside ASCII in it.
func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// hasASCII reports whether s has an ASCII byte in it.
func hasASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < utf8.RuneSelf {
			return true
		}
	}
	return false
}

// isAllLetters reports whether s is non-empty and made of letters only.
func isAllLetters(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

// apostropheCloses reports whether a single quote at position j-1 can end a
// quoted value: the value must be followed by the end of the segment, a
// separator, or closing punctuation. An apostrophe glued to a letter on its
// right ("don't", "O'Brien") is part of the word, not a closing quote.
func apostropheCloses(segment string, j int) bool {
	if j >= len(segment) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(segment[j:])
	return isSepRune(r) || strings.ContainsRune(",.;:)]}", r)
}

// apostropheOpens reports whether a single quote at position j-1 starts a
// quoted value. English prose is full of lone apostrophes — "John's",
// "patient's", "can't" — and treating each as an opening quote swallowed the
// rest of the line as one unscanned "value": a secret after "John's" passed
// untouched (B13). A single quote opens a value only when a closing one exists
// later in the same segment, sitting before a separator or the end.
func apostropheOpens(segment string, j int) bool {
	for k := j; k < len(segment); {
		r, w := utf8.DecodeRuneInString(segment[k:])
		if r == '\\' {
			k += w
			if k < len(segment) {
				_, w2 := utf8.DecodeRuneInString(segment[k:])
				k += w2
			}
			continue
		}
		if r == '\'' && apostropheCloses(segment, k+w) {
			return true
		}
		k += w
	}
	return false
}

// parseFloat parses a float from string, returns error if invalid.
// Strict: trailing junk ("9.9junk") is an error, unlike fmt.Sscanf which
// silently stops at the first non-numeric character.
func parseFloat(s string) (float64, error) {
	return strconv.ParseFloat(strings.TrimSpace(s), 64)
}

// parseInt parses an int from string, returns error if invalid
func parseInt(s string) (int, error) {
	return strconv.Atoi(strings.TrimSpace(s))
}

func envTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "y", "on":
		return true
	default:
		return false
	}
}

// compileSensitiveKeyPatterns builds the combined case-insensitive regex used by
// isSensitiveKey. It returns (nil, nil) when there is nothing to compile, and
// never terminates the process so WASM/SDK callers can recover from bad input.
func compileSensitiveKeyPatterns(patterns []string) (*regexp.Regexp, error) {
	valid := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if cleaned := strings.TrimSpace(p); cleaned != "" {
			valid = append(valid, cleaned)
		}
	}
	if len(valid) == 0 {
		return nil, nil
	}
	re, err := regexp.Compile("(?i)(" + strings.Join(valid, "|") + ")")
	if err != nil {
		return nil, fmt.Errorf("failed to compile combined sensitive key regex: %w", err)
	}
	return re, nil
}

// SkippedRegexRulesError reports rules that did not compile and were left out
// of a list that was otherwise applied. Callers that only check err != nil
// still learn that something was wrong; callers that want to keep going can
// inspect Skipped. The valid rules are in effect either way.
type SkippedRegexRulesError struct {
	List    string              // "custom regex list" or "safe regex list"
	Skipped []CustomRegexConfig // the rules that were dropped
	Errs    []error             // one compile error per skipped rule
}

func (e *SkippedRegexRulesError) Error() string {
	parts := make([]string, 0, len(e.Errs))
	for _, err := range e.Errs {
		parts = append(parts, err.Error())
	}
	return fmt.Sprintf("%s: skipped %d invalid rule(s): %s", e.List, len(e.Skipped), strings.Join(parts, "; "))
}

// checkRuleName rejects a rule name that holds a line break. The name is
// written into every marker of the rule ([HIDDEN:<name>:<hash>]), so a line
// break in it would split each redacted line in two and break the one line
// in, one line out contract every consumer of the output relies on.
func checkRuleName(name string) error {
	if strings.ContainsAny(name, "\r\n") {
		return fmt.Errorf("name %q holds a line break", name)
	}
	return nil
}

// compileRegexRules compiles raw pattern/name pairs into runtime rules. A rule
// whose name holds a line break or whose pattern does not compile is skipped, reported on stderr and returned inside a
// *SkippedRegexRulesError; the rest of the list is still returned as compiled
// rules. Before this (B14) the first bad pattern made the whole list vanish on
// the SDK/WASM path — silently, because init_config discards the error — so one
// stray bracket in a client's rules file switched off every client rule. The
// env path already filtered per rule (#166); this makes every path behave the
// same way.
func compileRegexRules(list string, raw []CustomRegexConfig) ([]CustomRegexRule, []CustomRegexConfig, error) {
	rules := make([]CustomRegexRule, 0, len(raw))
	valid := make([]CustomRegexConfig, 0, len(raw))
	var skipped *SkippedRegexRulesError
	for _, r := range raw {
		if err := checkRuleName(r.Name); err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: %s: skipping rule %q: %v\n", list, r.Pattern, err)
			if skipped == nil {
				skipped = &SkippedRegexRulesError{List: list}
			}
			skipped.Skipped = append(skipped.Skipped, r)
			skipped.Errs = append(skipped.Errs, fmt.Errorf("rule %q: %w", r.Pattern, err))
			continue
		}
		compiled, err := regexp.Compile(r.Pattern)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: %s: skipping invalid regex %q: %v\n", list, r.Pattern, err)
			if skipped == nil {
				skipped = &SkippedRegexRulesError{List: list}
			}
			skipped.Skipped = append(skipped.Skipped, r)
			skipped.Errs = append(skipped.Errs, fmt.Errorf("invalid regex %q: %w", r.Pattern, err))
			continue
		}
		rules = append(rules, CustomRegexRule{Regexp: compiled, Name: r.Name})
		valid = append(valid, r)
	}
	if skipped != nil {
		return rules, valid, skipped
	}
	return rules, valid, nil
}

// ApplySensitiveKeyPatterns stores regex patterns for sensitive key detection.
// The combined regex itself is rebuilt by UpdateConfig, so every entrypoint
// derives it the same way.
func (c *Config) ApplySensitiveKeyPatterns(patterns []string) error {
	cleaned := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if t := strings.TrimSpace(p); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	c.SensitiveKeyPatterns = cleaned
	_, err := compileSensitiveKeyPatterns(cleaned)
	return err
}

// ApplyCustomRegexes compiles custom redaction rules into c, including the
// combined "mega-regex" fast path. Returns an error for an invalid pattern.
func (c *Config) ApplyCustomRegexes(raw []CustomRegexConfig) error {
	// skipErr is non-nil when some rules were dropped; the valid ones are
	// applied below regardless and skipErr is returned at the end.
	rules, raw, skipErr := compileRegexRules("custom regex list", raw)
	c.CustomRegexes = rules

	if len(raw) == 0 {
		c.CombinedCustomRegex = nil
		c.CustomRegexNames = nil
		return skipErr
	}

	patterns := make([]string, 0, len(raw))
	names := make([]string, 0, len(raw))
	for _, r := range raw {
		// Each rule is wrapped in a capturing group to identify which matched.
		patterns = append(patterns, "("+r.Pattern+")")
		names = append(names, r.Name)
	}
	combined, err := regexp.Compile(strings.Join(patterns, "|"))
	if err != nil {
		// Fall back to the individual rules, matching prior behavior.
		log.Printf("WARNING: Failed to compile combined custom regex: %v. Fallback to individual checks.", err)
		c.CombinedCustomRegex = nil
		c.CustomRegexNames = nil
		return skipErr
	}
	c.CombinedCustomRegex = combined
	c.CustomRegexNames = names
	return skipErr
}

// ApplySafeRegexes compiles whitelist rules into c. Invalid rules are skipped
// and reported, the rest are applied (see compileRegexRules).
func (c *Config) ApplySafeRegexes(raw []CustomRegexConfig) error {
	rules, _, skipErr := compileRegexRules("safe regex list", raw)
	c.SafeRegexes = rules
	return skipErr
}

// DefaultConfig returns the built-in defaults (no env vars, no salt). Embedders
// like the WASM SDKs build on it so a partial override won't wipe SensitiveKeys.
func DefaultConfig() Config {
	cfg := Config{
		EntropyThreshold:        DefaultEntropyThreshold, // Adjusted for bigrams
		ConfidenceThreshold:     1.0,                     // High confidence required to skip false positives
		MinSecretLength:         DefaultMinSecretLength,  // Lower minimal length as we have better context
		DisableBigramCheck:      false,                   // Enable bigram check by default
		BigramDefaultScore:      -7.0,                    // Default for unknown bigrams
		AdaptiveThreshold:       false,                   // Disabled by default (User feedback)
		AdaptiveBaselineSamples: 100,                     // Default baseline sample size
		EntityTypeLabels:        false,                   // Legacy [HIDDEN:<hash>] format by default
		SensitiveKeys: []string{
			"pass", "secret", "token", "key", "cvv", "cvc", "auth", "sign",
			"password", "passwd", "api_key", "apikey", "access_token", "client_secret",
			"aws_access_key_id", "aws_secret_access_key", "gcp_credentials", "slack_token",
			// Chinese and Japanese: password, passphrase, secret key, token,
			// password (katakana).
			"密码", "口令", "密钥", "令牌", "パスワード",
		},
	}
	for i, k := range cfg.SensitiveKeys {
		cfg.SensitiveKeys[i] = strings.ToLower(strings.TrimSpace(k))
	}
	return cfg
}

// randomSalt returns 32 bytes from crypto/rand, the salt used whenever none is
// configured (CLI without PII_SALT, SDK without a salt).
func randomSalt() []byte {
	salt := make([]byte, 32)
	// CRITICAL SECURITY: this fails closed. Since Go 1.24 (go.mod requires
	// 1.26) crypto/rand.Read never returns an error: if the OS cannot supply
	// randomness it crashes the program irrecoverably, so there is no path
	// that falls back to a weak or fixed salt.
	_, _ = rand.Read(salt)
	return salt
}

func loadConfig() Config {
	return ApplyEnvOverrides(DefaultConfig())
}

// ApplyEnvOverrides lays the PII_* environment variables over cfg and returns
// the result. Package init calls it on DefaultConfig; the sidecar calls it on
// a policy file (LoadPolicyFile) so that an explicitly set variable always
// wins over the file — an operator can pin the salt or a threshold in the pod
// spec and no file can move it. A variable that is unset leaves the field as
// cfg has it. Invalid values warn and keep the field, as before.
//
// The salt is the one exception to "unset leaves the field": with no PII_SALT
// an empty cfg.Salt becomes a fresh random salt, but a salt already in cfg is
// kept, so a reload does not change the tags of a running process.
func ApplyEnvOverrides(cfg Config) Config {
	// Load Salt - CRITICAL SECURITY: Try secure, fallback to error log (don't panic library)
	if envSalt := os.Getenv("PII_SALT"); envSalt != "" {
		if len(envSalt) < 16 {
			if envTruthy(os.Getenv("PII_REQUIRE_STRONG_SALT")) {
				panic("FATAL: PII_SALT is too short (<16 bytes) and PII_REQUIRE_STRONG_SALT is enabled")
			}
			fmt.Fprintf(os.Stderr, "WARNING: PII_SALT is too short (<16 bytes). Weak security.\n")
		}
		cfg.Salt = []byte(envSalt)
	} else if len(cfg.Salt) == 0 {
		cfg.Salt = randomSalt()
	}

	// Load entropy threshold override
	if envThreshold := os.Getenv("PII_ENTROPY_THRESHOLD"); envThreshold != "" {
		if threshold, err := parseFloat(envThreshold); err == nil {
			cfg.EntropyThreshold = threshold
		} else {
			fmt.Fprintf(os.Stderr, "WARNING: PII_ENTROPY_THRESHOLD must be a number. Using default %v.\n", cfg.EntropyThreshold)
		}
	}

	// Load confidence threshold
	if envConfThreshold := os.Getenv("PII_CONFIDENCE_THRESHOLD"); envConfThreshold != "" {
		if confThreshold, err := parseFloat(envConfThreshold); err == nil {
			cfg.ConfidenceThreshold = confThreshold
		} else {
			fmt.Fprintf(os.Stderr, "WARNING: PII_CONFIDENCE_THRESHOLD must be a number. Using default %v.\n", cfg.ConfidenceThreshold)
		}
	}

	// Load minimum secret length override
	if envMinSecretLength := os.Getenv("PII_MIN_SECRET_LENGTH"); envMinSecretLength != "" {
		if minSecretLength, err := parseInt(envMinSecretLength); err == nil && minSecretLength > 0 && minSecretLength <= MaxMinSecretLength {
			cfg.MinSecretLength = minSecretLength
		} else {
			fmt.Fprintf(os.Stderr, "WARNING: PII_MIN_SECRET_LENGTH must be a positive integer <= %d. Using default %d.\n", MaxMinSecretLength, cfg.MinSecretLength)
		}
	}

	// Rules only: no value is hidden for looking random
	if envDisableEntropy := os.Getenv("PII_DISABLE_ENTROPY"); envDisableEntropy != "" {
		cfg.DisableEntropy = envTruthy(envDisableEntropy)
	}

	// Load bigram configuration
	if envDisableBigram := os.Getenv("PII_DISABLE_BIGRAM_CHECK"); envDisableBigram == "true" || envDisableBigram == "1" {
		cfg.DisableBigramCheck = true
	}

	if envBigramScore := os.Getenv("PII_BIGRAM_DEFAULT_SCORE"); envBigramScore != "" {
		if score, err := parseFloat(envBigramScore); err == nil {
			cfg.BigramDefaultScore = score
		} else {
			fmt.Fprintf(os.Stderr, "WARNING: PII_BIGRAM_DEFAULT_SCORE must be a number. Using default %v.\n", cfg.BigramDefaultScore)
		}
	}

	// Opt-in entity-type labels in redaction output: [HIDDEN:<type>:<hash>]
	if envTruthy(os.Getenv("PII_ENTITY_TYPE_LABELS")) {
		cfg.EntityTypeLabels = true
	}

	// Load adaptive threshold mode
	if envAdaptive := os.Getenv("PII_ADAPTIVE_THRESHOLD"); envAdaptive == "true" || envAdaptive == "1" {
		cfg.AdaptiveThreshold = true
		if envSamples := os.Getenv("PII_ADAPTIVE_SAMPLES"); envSamples != "" {
			if samples, err := parseInt(envSamples); err == nil && samples > 0 {
				cfg.AdaptiveBaselineSamples = samples
			}
		}
	}

	// Load Sensitive Keys (overrides the defaults seeded by DefaultConfig)
	if envKeys := os.Getenv("PII_SENSITIVE_KEYS"); envKeys != "" {
		cfg.SensitiveKeys = strings.Split(envKeys, ",")
		// Normalized
		for i, k := range cfg.SensitiveKeys {
			cfg.SensitiveKeys[i] = strings.ToLower(strings.TrimSpace(k))
		}
	}

	// Load Sensitive Key Patterns (regex). The combined regex is compiled by
	// UpdateConfig; a bad pattern warns rather than exits, as before.
	if envPatterns := os.Getenv("PII_SENSITIVE_KEY_PATTERNS"); envPatterns != "" {
		if err := cfg.ApplySensitiveKeyPatterns(strings.Split(envPatterns, ",")); err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: %v\n", err)
		}
	}

	// Load Custom Regex List. A malformed list or entry warns and is skipped
	// instead of terminating (B6): loadConfig also runs inside library
	// embedders via package init, where log.Fatalf would kill the host
	// process before its main() ever ran. Same policy as the
	// PII_SENSITIVE_KEY_PATTERNS path above.
	if envCustomRegex := os.Getenv("PII_CUSTOM_REGEX_LIST"); envCustomRegex != "" {
		var rawRules []CustomRegexConfig
		if err := json.Unmarshal([]byte(envCustomRegex), &rawRules); err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: PII_CUSTOM_REGEX_LIST ignored: invalid json format: %v\n", err)
		} else {
			rawRules = dropInvalidRegexRules("PII_CUSTOM_REGEX_LIST", rawRules)
			if err := cfg.ApplyCustomRegexes(rawRules); err != nil {
				fmt.Fprintf(os.Stderr, "WARNING: PII_CUSTOM_REGEX_LIST error: %v\n", err)
			}
		}
	}

	// Load Safe Regex List (Whitelist). Same warn-and-skip policy as above.
	if envSafeRegex := os.Getenv("PII_SAFE_REGEX_LIST"); envSafeRegex != "" {
		var rawRules []CustomRegexConfig
		if err := json.Unmarshal([]byte(envSafeRegex), &rawRules); err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: PII_SAFE_REGEX_LIST ignored: invalid json format: %v\n", err)
		} else {
			rawRules = dropInvalidRegexRules("PII_SAFE_REGEX_LIST", rawRules)
			if err := cfg.ApplySafeRegexes(rawRules); err != nil {
				fmt.Fprintf(os.Stderr, "WARNING: PII_SAFE_REGEX_LIST error: %v\n", err)
			}
		}
	}

	return cfg
}

// dropInvalidRegexRules filters out entries whose pattern does not compile,
// warning once per dropped rule, so a single typo disables that rule only —
// not the whole list and not the process (B6).
func dropInvalidRegexRules(envName string, raw []CustomRegexConfig) []CustomRegexConfig {
	valid := make([]CustomRegexConfig, 0, len(raw))
	for _, r := range raw {
		if _, err := regexp.Compile(r.Pattern); err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: %s: skipping invalid regex %q: %v\n", envName, r.Pattern, err)
			continue
		}
		valid = append(valid, r)
	}
	return valid
}

// buildConfigState compiles cfg into the immutable snapshot the scan engine
// reads: the derived sensitive-key regex and an HMAC pool keyed to cfg.Salt.
// Shared by UpdateConfig (publishes the snapshot globally) and NewScanner
// (keeps the snapshot private to one Scanner instance).
func buildConfigState(cfg Config) *configState {
	// Rebuild derived state from the raw config fields. Doing this here (rather
	// than only while parsing env vars) is what lets the WASM/SDK entrypoints
	// honor SensitiveKeyPatterns exactly like the CLI does.
	re, err := compileSensitiveKeyPatterns(cfg.SensitiveKeyPatterns)
	if err != nil {
		log.Printf("WARNING: %v", err)
		re = nil
	}

	// HMAC pool keyed by this config's salt. Captured in the closure so it is
	// bound to the snapshot, not to a shared mutable global.
	salt := cfg.Salt
	pool := &sync.Pool{
		New: func() interface{} {
			return hmac.New(sha256.New, salt)
		},
	}

	return &configState{
		config:         cfg,
		sensitiveRegex: re,
		hmacPool:       pool,
		keyMatcher:     newKeyMatcher(cfg.SensitiveKeys),
		bigrams:        newBigramTable(cfg.BigramDefaultScore),
		plainTokens:    plainTokensAllowed(&cfg, re != nil),
	}
}

// UpdateConfig updates the global configuration and resets the HMAC pool.
// This is primarily used for WASM environments where config is dynamic.
func UpdateConfig(cfg Config) {
	// Publish the whole snapshot in one atomic store. Readers on the hot path
	// (cfgState) never observe a partially-updated configuration, so
	// UpdateConfig is safe to call concurrently with ScanAndRedact.
	activeConfig.Store(buildConfigState(cfg))
}

// AdaptiveThresholdEnabled reports whether the package-level configuration
// has the adaptive entropy threshold on. That mode learns its baseline from
// the first lines in the order they are scanned, so a caller that scans
// lines on several goroutines (the CLI with PII_WORKERS) uses this to fall
// back to one line at a time.
func AdaptiveThresholdEnabled() bool {
	return cfgState().config.AdaptiveThreshold
}

// Scanner is an instance-based redactor built from its own immutable Config
// snapshot. Unlike the package-level ScanAndRedact/UpdateConfig pair (which
// share one process-wide configuration), a Scanner's configuration is fixed
// at construction time by NewScanner and never changes — so independently
// configured Scanners can be used concurrently without one call's config
// affecting another's, and without affecting the package-level default.
type Scanner struct {
	*configState
}

// NewScanner builds a Scanner from cfg. Callers that only want the built-in
// defaults plus a few overrides should start from DefaultConfig() rather than
// a bare Config{}, the same way UpdateConfig callers already do — an empty
// Config has no SensitiveKeys and a zero EntropyThreshold.
func NewScanner(cfg Config) *Scanner {
	return &Scanner{configState: buildConfigState(cfg)}
}

// -----------------------------------------------------------------------------
// 1. Core Entropy Logic
// -----------------------------------------------------------------------------

func CalculateComplexity(token string) float64 {
	return cfgState().calculateComplexity(token)
}

// sentenceEndWord returns the word in front of the '.', '!' or '?' that ends
// token, or "" when token is not a word followed by up to three of them. The
// punctuation is one more distinct character and a second character class,
// worth 0.7 on a word of seven letters, and that alone carried Tuesday. and
// Friday! over the threshold.
//
// A word here is letters only, written the way words are (lowercase,
// Capitalised, CAPITALS, or a camelCase name that reads as words, GitHub),
// and reading like one: its letter pairs average above
// sentenceWordMinBigramAvg.
// The second half matters. A password of random letters at the end of a
// sentence (Your temporary password is kXqWzRtP.) is too short to pass the
// threshold on its own and was hidden only thanks to the full stop; such a run
// fails the shape or the pairs and keeps being scored whole. So does a token
// with a digit or a symbol anywhere in it (Welcome1!, hunter2.), where the
// last character may be part of the password. A word in another script has no
// pairs in the English table and is taken by its shape.
func (st *configState) sentenceEndWord(token string) string {
	end := len(token)
	for end > 0 && len(token)-end < 3 && (token[end-1] == '.' || token[end-1] == '!' || token[end-1] == '?') {
		end--
	}
	if end == len(token) || end < 2 {
		return ""
	}
	word := token[:end]
	ascii, upper, lower, innerUpper := true, 0, 0, false
	for i, r := range word {
		switch {
		case !unicode.IsLetter(r):
			return ""
		case unicode.IsUpper(r):
			upper++
			innerUpper = innerUpper || i > 0
		default:
			lower++
		}
		ascii = ascii && r < 0x80
	}
	if innerUpper && lower > 0 && (!ascii || !st.isCamelWordCompound(word)) {
		return ""
	}
	if !ascii {
		return word
	}
	sum := 0.0
	for i := 1; i < len(word); i++ {
		sum += st.letterBigram(word[i-1], word[i])
	}
	if sum/float64(len(word)-1) <= sentenceWordMinBigramAvg {
		return ""
	}
	return word
}

// sentenceWordMinBigramAvg is the letter-pair average a word must exceed for
// sentenceEndWord to leave the punctuation after it out of the score. It is
// stricter than compoundMinBigramAvg because one word is all the evidence
// there is. Measured at -6.2: 93% of the lowercase dictionary words of 4 to 10
// letters (/usr/share/dict/words) and of a list of everyday words are above it, against 9.8% of
// random lowercase runs of 8 letters, 5.9% of 12 and 3.6% of 16 (at -6.5:
// 98% of words, but 31%, 28% and 25% of the random runs).
const sentenceWordMinBigramAvg = -6.2

// calculateComplexity is CalculateComplexity's config-aware implementation,
// callable on any configState (the global snapshot or a Scanner's own) so a
// Scanner instance's bigram/entropy config is honored instead of silently
// falling back to the package-level default.
func (st *configState) calculateComplexity(token string) float64 {
	return st.classComplexity(token, classOf(token))
}

// classComplexity is calculateComplexity for a caller that has the class of
// token already.
func (st *configState) classComplexity(token string, class tokenClass) float64 {
	// A compound of word-shaped parts (gpt-4o-mini, search.max_results,
	// sentence-transformers/all-MiniLM-L6-v2) is scored as its most complex
	// part. Scored whole it looked random for three reasons that say nothing
	// about randomness: Shannon adds up across distinct words, the separator
	// counts as an extra character class, and every pair touching a separator
	// or a digit is an unknown bigram, which pulls an English compound out of
	// the English band. A secret is a random run, and a random run fails the
	// part shape or scores high on its own, so it is still caught.
	if !class.has(hasJoint) || !st.isWordCompound(token) {
		// A letters-only camelCase name with no separator at all
		// (SecurityCtrlr, an OCPP 2.0.1 component) is scored word by word too:
		// scored as one run, an abbreviated word (Ctrlr) breaks the English
		// pairs and lifts the name over the threshold. A token with / or -
		// stays one run (see partComplexity).
		if class.has(hasDigit) && st.isCamelDigitCompound(token) ||
			!class.has(hasJoint) && st.isCamelWordCompound(token) {
			return st.camelPartsComplexity(token)
		}
		return st.calculateRawComplexity(token)
	}
	best := 0.0
	// A name with an index (SyncWorker_3) has its camelCase name scored word
	// by word, like a part of a dotted name: see isIndexedName.
	dotted := !strings.ContainsAny(token, "-_/") || isIndexedName(token)
	for part, next := nextCompoundPart(token, 0); part != ""; part, next = nextCompoundPart(token, next) {
		// A part cannot score above log2(len) plus the largest class bonus
		// (1.5) and bigram adjustment (0.5); skip it when that bound cannot
		// beat the best part so far.
		if len(part) < len(logTable) && logTable[len(part)]+2.0 <= best {
			continue
		}
		if s := st.partComplexity(part, dotted); s > best {
			best = s
		}
	}
	return best
}

// readsAsWords reports whether calculateComplexity scores token word by word:
// a compound of word-shaped parts, or a camelCase name that reads as words.
// processAndAppend asks it for the name in a log prefix (see
// segmentState.bracketAfterContext).
func (st *configState) readsAsWords(token string) bool {
	return st.isWordCompound(token) || st.isCamelDigitCompound(token) ||
		(!strings.ContainsAny(token, "-._/") && st.isCamelWordCompound(token))
}

// partComplexity scores one part of a compound. A camelCase part that reads
// as words (NetworkClient, ObjectMapper, Http2FrameCodec) is scored as its
// most complex word, the way a standalone camelCase name with a digit
// already is: scored as one run, NetworkClient reaches 3.89 and ObjectMapper
// 3.75, so org.apache.kafka.clients.NetworkClient was hidden on every line
// of a Java log although every part of it is a word. The word-by-word score
// for a letters-only camelCase part applies to dotted names only: the same
// rule on a User-Agent component (MobileSafari/604.1, XiaoMi/MiuiBrowser)
// changed 1 394 of 300 000 access-log lines, a separate decision. Anything
// else is one run.
func (st *configState) partComplexity(part string, dotted bool) float64 {
	if st.isCamelDigitCompound(part) || (dotted && st.isCamelWordCompound(part)) {
		return st.camelPartsComplexity(part)
	}
	return st.calculateRawComplexity(part)
}

// isCamelWordCompound reports whether token is a camelCase name of letters
// only that reads like words: at least two words, each of two or more
// letters and one of three or more, letter pairs averaging above
// compoundMinBigramAvg, and no sensitive word inside. A run of capitals with
// single lowercase letters between them (XkQpZm) fails the two-letter rule.
func (st *configState) isCamelWordCompound(token string) bool {
	if st.config.DisableBigramCheck || len(token) > 128 {
		return false
	}
	nParts, hasWord := 0, false
	sum, pairs := 0.0, 0
	for p, next := nextCamelPart(token, 0); p != ""; p, next = nextCamelPart(token, next) {
		nParts++
		if len(p) < 2 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if !isASCIILetter(p[i]) {
				return false
			}
		}
		if len(p) >= 3 {
			hasWord = true
		}
		for i := 1; i < len(p); i++ {
			sum += st.letterBigram(p[i-1], p[i])
			pairs++
		}
	}
	if nParts < 2 || !hasWord || (pairs > 2 && sum/float64(pairs) <= compoundMinBigramAvg) {
		return false
	}
	return !st.namesSecret(token)
}

// isCamelDigitCompound reports whether token is a camelCase name with a number
// inside a word (s3BucketName, http2Enabled, x509Subject) that reads like
// words. Scored whole, the digit adds a character class and breaks two letter
// pairs, which lifts such a name over the threshold in prose and in quoted
// values, while the same name without the digit stays under it. The tests are
// the ones isWordCompound applies to a compound split on - . _ /: at least two
// parts, one of them a word of three or more letters, letter pairs averaging
// above compoundMinBigramAvg, and no sensitive word inside (namesSecret), so
// krb5KeyVersionNumber keeps its whole-token score because it names "key".
func (st *configState) isCamelDigitCompound(token string) bool {
	if st.config.DisableBigramCheck || len(token) > 128 ||
		!strings.ContainsAny(token, "0123456789") || !isCamelCaseWithDigits(token) {
		return false
	}
	nParts, hasWord := 0, false
	sum, pairs := 0.0, 0
	for p, next := nextCamelPart(token, 0); p != ""; p, next = nextCamelPart(token, next) {
		nParts++
		letters := 0
		for letters < len(p) && isASCIILetter(p[letters]) {
			letters++
		}
		if letters >= 3 {
			hasWord = true
		}
		for i := 1; i < letters; i++ {
			sum += st.letterBigram(p[i-1], p[i])
			pairs++
		}
	}
	if nParts < 2 || !hasWord || (pairs > 2 && sum/float64(pairs) <= compoundMinBigramAvg) {
		return false
	}
	return !st.namesSecret(token)
}

// camelPartsComplexity scores a camelCase name as its most complex part, the
// way calculateComplexity scores a compound split on - . _ /.
func (st *configState) camelPartsComplexity(token string) float64 {
	best := 0.0
	for p, next := nextCamelPart(token, 0); p != ""; p, next = nextCamelPart(token, next) {
		if s := st.calculateRawComplexity(p); s > best {
			best = s
		}
	}
	return best
}

// nextCamelPart returns the camelCase word of token that starts at i (krb5,
// Key, Version...) and the index of the next one; "" at the end.
func nextCamelPart(token string, i int) (string, int) {
	if i >= len(token) {
		return "", len(token)
	}
	j := i + 1
	for j < len(token) && (token[j] < 'A' || token[j] > 'Z') {
		j++
	}
	return token[i:j], j
}

// calculateRawComplexity scores token as one run of characters: Shannon
// entropy plus the character-class bonus plus the bigram adjustment.
func (st *configState) calculateRawComplexity(token string) float64 {
	if score, ok := st.asciiComplexity(token); ok {
		return score
	}
	if len(token) == 0 {
		return 0
	}

	// 1. Shannon Entropy
	entropy := calculateShannon(token)

	// 2. Class Bonus
	bonus := calculateClassBonus(token)

	// 3. Bigram Check (English Likelihood)
	bigramScore := st.calculateBigramAdjustment(token)

	return entropy + bonus + bigramScore
}

// isWordCompound reports whether token, split on - . _ / , reads as a
// compound of words. Every part must be word-shaped: ASCII letters and digits
// only, at most 24 characters, laid out as letters, then up to 8 digits, then
// up to 2 letters (claude, MiniLM, v2, Qwen2, 4o, 70b, 20250805), with no
// single lowercase letter between capitals in a run of four or more letters
// (XkQpZm is not a word). At least one part must be a word of three or more
// letters, and the token must not name a secret (see namesSecret). And the
// letters must read like words: the pairs of adjacent letters inside the parts
// average above compoundMinBigramAvg, unless there are only one or two of
// them (gpt-4o-2024-08-06), too few to judge. Without that test a recovery
// code such as pdgw-mln1-45zz-52wl passed: each of its chunks fits the shape
// and is too short to score as random on its own. For the same reason parts
// that all have one length of four or more are a generated code
// (abcd-efgh-ijkl-mnop, XXXXX-XXXXX-XXXXX), not words: the short English table
// lets about a quarter of random lowercase groups through the bigram test,
// and group size is what code generators fix.
func (st *configState) isWordCompound(token string) bool {
	if st.config.DisableBigramCheck || len(token) > 128 || !strings.ContainsAny(token, "-._/") {
		return false
	}
	first, next := nextCompoundPart(token, 0)
	// Generated codes are dash-separated (abcd-efgh-ijkl-mnop,
	// XXXXX-XXXXX-XXXXX); a dotted name with equal parts is a logger or a
	// package (flaskUI.restapi, lights.sensors) and is judged by its letter
	// pairs alone.
	dotOnly := !strings.ContainsAny(token, "-_/")
	nParts, hasWord, sameLength := 0, false, len(first) >= 4 && !dotOnly
	sum, pairs := 0.0, 0
	for p := first; p != ""; p, next = nextCompoundPart(token, next) {
		nParts++
		sameLength = sameLength && len(p) == len(first)
		letters, ok := wordShapedPart(p, dotOnly)
		if !ok {
			// A thread or worker name whose first word is two letters
			// (DbWorker_0, IoWorker_3, OkHttpClient_2) fails the shape test:
			// with an index the name is not a dotted part, and one lowercase
			// letter alone between capitals counts as a random run there. The
			// same name without the index reads as camelCase words, so with an
			// index a two-letter first word is allowed when the words after it
			// are three letters or more and read like English (see
			// isTwoLetterPrefixedName). Letting any lone lowercase letter
			// through for indexed names kept 253 more of 5 000 random
			// mixed-case tokens; this rule keeps 9 more (254 -> 263), and the
			// general camelCase rule would have kept 62 more.
			if !isIndexedName(token) || !st.isTwoLetterPrefixedName(p) {
				return false
			}
			letters = len(p)
		}
		if letters == len(p) && letters >= 3 {
			hasWord = true
		}
		for i := 1; i < len(p); i++ {
			if isASCIILetter(p[i-1]) && isASCIILetter(p[i]) {
				sum += st.letterBigram(p[i-1], p[i])
				pairs++
			}
		}
	}
	if nParts < 2 || !hasWord || sameLength || (pairs > 2 && sum/float64(pairs) <= compoundMinBigramAvg) {
		return false
	}
	return !st.namesSecret(token)
}

// isTwoLetterPrefixedName reports whether p is a camelCase name whose first
// word is two letters, a capital and a lowercase one, followed by words of
// three letters or more that read like English by the letter-pair table:
// DbWorker, IoWorker, OkHttpClient, UiThread. A run with a second two-letter
// word (XkQpZm, DaSoQzg) or a lowercase start (crOgLew) is not one, and the
// pairs of the words after the prefix must average above
// compoundMinBigramAvg, so OsPctd is not one either. The caller has found
// the name in front of an index.
func (st *configState) isTwoLetterPrefixedName(p string) bool {
	if len(p) < 5 || len(p) > 64 || !isUpperASCII(p[0]) || !isLowerASCII(p[1]) || !isUpperASCII(p[2]) {
		return false
	}
	sum, pairs := 0.0, 0
	for w, next := nextCamelPart(p, 2); w != ""; w, next = nextCamelPart(p, next) {
		if len(w) < 3 {
			return false
		}
		for i := 0; i < len(w); i++ {
			if !isASCIILetter(w[i]) {
				return false
			}
		}
		for i := 1; i < len(w); i++ {
			sum += st.letterBigram(w[i-1], w[i])
			pairs++
		}
	}
	return pairs > 0 && sum/float64(pairs) > compoundMinBigramAvg && !st.namesSecret(p)
}

func isUpperASCII(c byte) bool { return c >= 'A' && c <= 'Z' }
func isLowerASCII(c byte) bool { return c >= 'a' && c <= 'z' }

// isIndexedName reports whether token is one name followed by a number or
// several, joined by '_' or '-': SyncWorker_3, TaskRunner_10, SyncWorker-3.
// That is how thread pools and worker pools name their members, and the name
// sits in the prefix of every line a worker logs. The camelCase name is then
// scored word by word, as it already is when it stands alone: scored as one
// run, SyncWorker reaches 3.622 against the 3.6 threshold, so Home Assistant's
// (SyncWorker_3) was hidden on every line from a worker thread while a bare
// SyncWorker and (MainThread) were not. The index says nothing about the
// name: on 20 000 random letter and letter-digit tokens with an index, none
// is kept by this rule that main does not already keep without the index. A
// token with '.' or '/' is not an indexed name, so MobileSafari/604.1 in a
// User-Agent keeps its one-run score (see partComplexity).
func isIndexedName(token string) bool {
	if strings.ContainsAny(token, "./") {
		return false
	}
	_, next := nextCompoundPart(token, 0)
	n := 0
	for p := ""; ; n++ {
		if p, next = nextCompoundPart(token, next); p == "" {
			break
		}
		for i := 0; i < len(p); i++ {
			if !isASCIIDigit(p[i]) {
				return false
			}
		}
	}
	return n > 0
}

// nextCompoundPart returns the first non-empty part of token at or after i,
// split on - . _ / , and the index to continue from; "" when there is none.
func nextCompoundPart(token string, i int) (string, int) {
	for i < len(token) {
		start := i
		for i < len(token) && token[i] != '-' && token[i] != '.' && token[i] != '_' && token[i] != '/' {
			i++
		}
		if i > start {
			return token[start:i], i + 1
		}
		i++
	}
	return "", len(token)
}

// namesSecret reports whether token contains one of the configured sensitive
// words, by the same substring and pattern rules isSensitiveKey uses. A
// compound that names a secret (auth_CZIenvzL, pass-CknfJJmpAlpn) is where a
// secret sits behind a word, so it keeps the whole-token score. This cannot
// call isSensitiveKey itself, which scores long keys and would recurse.
func (st *configState) namesSecret(token string) bool {
	// isWordCompound caps token at 128 bytes, so the lowered copy lives on the
	// stack.
	var buf [128]byte
	low := buf[:len(token)]
	for i := 0; i < len(token); i++ {
		low[i] = lowerASCIIByte(token[i])
	}
	for _, sk := range st.config.SensitiveKeys {
		if bytes.Contains(low, []byte(sk)) {
			if st.secretWordIsOrdinary(token) {
				break
			}
			return true
		}
	}
	return st.sensitiveRegex != nil && st.sensitiveRegex.MatchString(token)
}

// compoundMinBigramAvg is the letter-pair average a compound must exceed to be
// scored part by part. Random letters average about -6.6 against the English
// table at the default -7.0 for an unknown pair (a fifth of pairs are in the
// table, near -5.3); on the corpora the cut was chosen on, real model ids and
// setting keys with three or more pairs measured -6.44 and up and random chunk
// codes -6.67 and down.
const compoundMinBigramAvg = -6.5

// wordShapedPart reports whether p is shaped like one part of an identifier
// (see isWordCompound) and returns the length of its leading letter run.
func wordShapedPart(p string, dotted bool) (int, bool) {
	if len(p) > 24 {
		return 0, false
	}
	i := 0
	for i < len(p) && isASCIILetter(p[i]) {
		i++
	}
	letters := i
	for i < len(p) && isASCIIDigit(p[i]) {
		i++
	}
	if i-letters > 8 {
		return 0, false
	}
	tail := i
	for i < len(p) && isASCIILetter(p[i]) {
		i++
	}
	if i != len(p) {
		return 0, false
	}
	if i-tail > 2 {
		// A version or size prefix before a word: v2restapi, v1client,
		// s3client, Http2FrameCodec. A short letter run (at most 4), one or
		// two digits, then a word of three or more letters. Logger names in
		// Python and Java are full of these, and scored whole they looked
		// random (flaskUI.v2restapi scored 5.35 against 3.6).
		// Exactly one digit, a leading run of one letter (v2, s3) or of a
		// word (Http2), and a word after it. Two leading letters or two
		// digits let random file names through (cm6hlrso, wlh26ayb).
		// Dotted names only: on the access-log corpus the same shape in a
		// URL value is a random file name (note9mmm.jpg, cm6hlrso.jpg).
		if !dotted || letters == 0 || letters == 2 || letters > 4 || tail-letters != 1 || i-tail < 4 {
			return 0, false
		}
		// A one-letter prefix is a version (v2) or s3; a word prefix (Http2)
		// is followed by a camelCase word. note9blue.jpg and y5prime.jpg,
		// file names on the access-log corpus, fit neither.
		if letters == 1 && p[0] != 'v' && p[0] != 'V' && p[0] != 's' && p[0] != 'S' {
			return 0, false
		}
		if letters >= 3 && (p[tail] < 'A' || p[tail] > 'Z') {
			return 0, false
		}
		letters, p = i-tail, p[tail:]
	}
	if letters >= 4 {
		// One lowercase letter alone between capitals is a name (MyApp,
		// McDonald) in a dotted logger name; two or more are a random run of
		// mixed case (XkQpZm). Outside dotted names the old rule stands: the
		// relaxation alone changed 2 000 User-Agent lines (YaBrowser, iPhone)
		// on the access-log corpus.
		alone := 0
		for j := 0; j < letters; j++ {
			lowerAlone := p[j] >= 'a' && p[j] <= 'z' &&
				(j == 0 || p[j-1] < 'a' || p[j-1] > 'z') &&
				(j+1 == letters || p[j+1] < 'a' || p[j+1] > 'z')
			if lowerAlone {
				if alone++; alone > 1 || !dotted {
					return 0, false
				}
			}
		}
	}
	return letters, true
}

func calculateShannon(token string) float64 {
	if len(token) == 0 {
		return 0
	}

	// Optimization: Stack allocation for ASCII-only tokens (common case)
	// Checks for ASCII and populates counts in one pass.
	// If non-ASCII found, falls back to map. Only bytes below utf8.RuneSelf
	// are ever counted here, so the array stops there: zeroing and ranging
	// 256 entries cost a short token more than the counting itself.
	// present marks the counted bytes, so the sum visits only those, in the
	// same order as a walk over the whole array would.
	var counts [utf8.RuneSelf]int
	var present [2]uint64
	isASCII := true
	totalChars := 0

	// Use byte iteration for speed
	for i := 0; i < len(token); i++ {
		b := token[i]
		if b >= utf8.RuneSelf {
			isASCII = false
			break
		}
		counts[b]++
		present[b>>6] |= 1 << (b & 63)
		totalChars++
	}

	if isASCII {
		entropy := 0.0
		// logTable is filled in init() by the same math.Log2 calls, so a
		// lookup is bit-identical to computing Log2 directly; indices >= 256
		// (tokens longer than 255 bytes) fall back to math.Log2.
		var logLen float64
		if totalChars < 256 {
			logLen = logTable[totalChars]
		} else {
			logLen = math.Log2(float64(totalChars))
		}
		for half, set := range present {
			for ; set != 0; set &= set - 1 {
				count := counts[half<<6|bits.TrailingZeros64(set)]
				var logCount float64
				if count < 256 {
					logCount = logTable[count]
				} else {
					logCount = math.Log2(float64(count))
				}
				p := float64(count) / float64(totalChars)
				entropy -= p * (logCount - logLen)
			}
		}
		return entropy
	}

	// Fallback: Unicode (Allocates map)
	freq := make(map[rune]int)
	totalChars = 0
	for _, r := range token {
		freq[r]++
		totalChars++
	}

	entropy := 0.0
	logLen := math.Log2(float64(totalChars))

	for _, count := range freq {
		p := float64(count) / float64(totalChars)
		entropy -= p * (math.Log2(float64(count)) - logLen)
	}
	return entropy
}

func calculateClassBonus(token string) float64 {
	hasUpper := false
	hasLower := false
	hasDigit := false
	hasSymbol := false

	for _, r := range token {
		if unicode.IsUpper(r) {
			hasUpper = true
		}
		if unicode.IsLower(r) {
			hasLower = true
		}
		if unicode.IsDigit(r) {
			hasDigit = true
		}
		if unicode.IsPunct(r) || unicode.IsSymbol(r) {
			hasSymbol = true
		}
	}

	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSymbol {
		classes++
	}

	if classes > 1 {
		return float64(classes-1) * 0.5
	}
	return 0.0
}

func (st *configState) calculateBigramAdjustment(token string) float64 {
	// CONDITIONAL: Can be disabled for non-English logs
	if st.config.DisableBigramCheck || len(token) <= 3 {
		return 0.0
	}

	sumProb := 0.0
	count := 0
	if isASCIIString(token) {
		// For pure-ASCII tokens strings.ToLower only maps A-Z, so an inline
		// byte lowercase produces the same bigrams without the per-token
		// allocation.
		prev := lowerASCIIByte(token[0])
		for i := 1; i < len(token); i++ {
			cur := lowerASCIIByte(token[i])
			sumProb += st.bigramProbBytes(prev, cur)
			count++
			prev = cur
		}
	} else {
		// The bigram table is English and byte-indexed, so taking bigrams two
		// bytes at a time cuts multibyte runes in half: every pair read out of
		// a Cyrillic (or any non-Latin) word is unknown by construction and the
		// token collapses onto BigramDefaultScore no matter what it says. Score
		// only the pairs whose characters are both ASCII and adjacent; a token
		// with no such pair leaves count at 0 and gets no adjustment at all.
		var prev byte
		havePrev := false
		for _, r := range token {
			if r >= utf8.RuneSelf {
				havePrev = false
				continue
			}
			cur := lowerASCIIByte(byte(r))
			if havePrev {
				sumProb += st.bigramProbBytes(prev, cur)
				count++
			}
			prev, havePrev = cur, true
		}
	}

	if count > 0 {
		avgProb := sumProb / float64(count)
		// If avgProb > -5.8, it's likely English or common text.
		// We reduce complexity score to avoid false positives.
		if avgProb > -5.8 {
			return -1.5 // Penalize score (make it "safer")
		} else if avgProb < -7.0 {
			return 0.5 // Boost score (more random)
		}
	}
	return 0.0
}

// isASCIIString reports whether s contains only single-byte (ASCII) runes.
func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// lowerASCIIByte lowercases A-Z; all other bytes pass through unchanged,
// which is exactly what strings.ToLower does to a pure-ASCII string.
// loweredToken is a token's lower-case form for the case-insensitive
// checks in processAndAppend. An ASCII token of up to 64 bytes is lowered
// into buf, on the stack; a longer or non-ASCII token keeps a
// strings.ToLower copy, since Unicode lowering can change byte lengths
// (the Kelvin sign becomes k). The checks go through is and in only, so
// the two forms cannot be mixed up: the string(buf[:n]) in their
// comparison and map index does not allocate.
type loweredToken struct {
	src string
	buf [64]byte
	n   int    // bytes of buf in use when ascii
	low string // the lowered token when it is not in buf: src or a copy
	// ascii is true when buf holds the lowered token.
	ascii bool
}

func newLoweredToken(src string) loweredToken {
	t := loweredToken{src: src}
	if class := classOf(src); !class.has(hasUpper | hasWide) {
		t.ascii, t.low = true, src // lowered as it is
		return t
	}
	if len(src) <= len(t.buf) && !hasNonASCII(src) {
		t.ascii = true
		for i := 0; i < len(src); i++ {
			t.buf[i] = lowerASCIIByte(src[i])
		}
		t.n = len(src)
		return t
	}
	t.low = strings.ToLower(src)
	return t
}

// is reports whether the lowered token is lit.
func (t *loweredToken) is(lit string) bool {
	if t.low != "" {
		return t.low == lit
	}
	return string(t.buf[:t.n]) == lit
}

// in reports whether the lowered token is in the word set.
func (t *loweredToken) in(words map[string]bool) bool {
	if t.low != "" {
		return words[t.low]
	}
	return words[string(t.buf[:t.n])]
}

// forBigrams is the string calculateBigramAdjustment scores: the token as it
// is when ASCII, since the scorer folds ASCII case itself, else the lowered
// copy, as before.
func (t *loweredToken) forBigrams() string {
	if t.ascii {
		return t.src
	}
	return t.low
}

// valueLiterals are the JSON and Python literals (true, false, null, none)
// that processAndAppend never takes for a secret.
var valueLiterals = map[string]bool{"true": true, "false": true, "null": true, "none": true}

func lowerASCIIByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// entityLabel returns the entity-type label to embed in the redaction marker
// when EntityTypeLabels is enabled, or "" for the legacy unlabeled format.
// The set of types is deliberately small and fixed: card, key, context, url,
// regex, entropy, plus the issuer names of the built-in signature detectors in
// signatures.go (named custom rules keep their own name instead).
func (st *configState) entityLabel(entityType string) string {
	if st.config.EntityTypeLabels {
		return entityType
	}
	return ""
}

func (st *configState) redactWithHMAC(sensitiveData string, name string, strategy string, sb *strings.Builder) {
	if RedactionCallback != nil {
		if strategy == "" {
			strategy = "entropy"
		}
		RedactionCallback(strategy)
	}

	pool := st.hmacPool
	mac := pool.Get().(hash.Hash)
	defer pool.Put(mac)

	mac.Reset()
	mac.Write([]byte(sensitiveData))

	// Zero-allocation hex encoding using stack buffer
	var buf [32]byte
	sum := mac.Sum(buf[:0])

	// Write [HIDDEN
	sb.WriteString("[HIDDEN")

	// Optional Name
	if name != "" {
		sb.WriteRune(':')
		sb.WriteString(name)
	}

	// Separator for hash
	sb.WriteRune(':')

	// Hex encode first 3 bytes (6 chars) directly to builder
	// We can manually hex encode to avoid string conv
	dst := make([]byte, 6)
	hex.Encode(dst, sum[:3])
	sb.Write(dst)

	sb.WriteString("]")
}

// -----------------------------------------------------------------------------
// 2. Main Scanner (Quotes & Key-Value Aware)
// -----------------------------------------------------------------------------

// ScanAndRedact redacts logLine using the package-level configuration (see
// UpdateConfig). It is a thin wrapper around the same engine a Scanner
// instance uses; construct a Scanner via NewScanner for an isolated,
// immutable configuration instead of the shared package-level one.
func ScanAndRedact(logLine string) string {
	return cfgState().ScanAndRedact(logLine)
}

// ScanAndRedact is configState's redaction engine. Scanner embeds
// *configState, so this is promoted as (*Scanner).ScanAndRedact; the
// package-level ScanAndRedact above is a thin wrapper calling it on the
// globally published snapshot.
func (st *configState) ScanAndRedact(logLine string) string {
	if len(logLine) == 0 {
		return ""
	}
	sb := bufferPool.Get().(*strings.Builder)
	sb.Reset()
	sb.Grow(len(logLine) + 100)
	defer bufferPool.Put(sb)

	st.scanLine(logLine, sb, 0)
	return st.hideLeftover(sb.String())
}

// ScanAndRedactText redacts text that may span several lines, scanning each
// line on its own. ScanAndRedact is a single-line engine: '\n' is not a token
// separator, so a value at the end of a line would otherwise be scored
// together with its newline (and the first token of the next line). That
// defeats structural safe rules such as isPlainDecimal and swallows the
// newline inside the redaction marker, changing the line count (#184). Line
// endings ("\n" and "\r\n") are preserved, so the output has exactly as
// many lines as the input — the same contract the CLI gives stdin. A "\r"
// that ends the text is kept as well, after the last line and not inside it.
func ScanAndRedactText(text string) string {
	return cfgState().ScanAndRedactText(text)
}

// ScanAndRedactText is the multi-line counterpart of ScanAndRedact; Scanner
// embeds *configState, so it is promoted as (*Scanner).ScanAndRedactText.
func (st *configState) ScanAndRedactText(text string) string {
	// The fast path is a text of one line with no "\r" to split off. A lone
	// line that ends in "\r" goes through the loop like the last line of a
	// longer text, so the same value gets the same tag either way and the
	// "\r" stays outside the marker.
	if strings.IndexByte(text, '\n') == -1 && !strings.HasSuffix(text, "\r") {
		return st.ScanAndRedact(text)
	}
	var sb strings.Builder
	sb.Grow(len(text) + 100)
	var pairs PairFollower
	for len(text) > 0 {
		line, ending := text, ""
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			line, ending, text = text[:i], "\n", text[i+1:]
		} else {
			text = ""
		}
		if strings.HasSuffix(line, "\r") {
			line, ending = line[:len(line)-1], "\r"+ending
		}
		if pairs.next(st, line) {
			sb.WriteString(st.scanNamedValue(line))
		} else {
			sb.WriteString(st.ScanAndRedact(line))
		}
		sb.WriteString(ending)
	}
	return sb.String()
}

// scanLine is the zero-allocation internal version of ScanAndRedact.
// depth tracks nesting of the recursive token machinery (see
// maxTokenRecursionDepth); top-level callers pass 0.
func (st *configState) scanLine(logLine string, sb *strings.Builder, depth int) {
	if len(logLine) == 0 {
		return
	}

	// Git diff header lines carry file paths and object hashes only, never
	// values, and their a/ b/ relative paths and abbreviated hash ranges
	// score above the entropy threshold (#186). Structural rule, top level
	// only: a header is a whole line, not a quoted fragment inside one.
	if depth == 0 && isGitDiffHeader(logLine) {
		sb.WriteString(logLine)
		return
	}

	// The BEGIN/END framing of a PEM private key is a whole line with spaces in
	// it, so no token ever carries the signature. Mark the line as a whole: it
	// holds no secret itself, but it is what makes the event countable and
	// attributable. The body lines are high-entropy base64 and are redacted by
	// the entropy engine on their own.
	if depth == 0 && isPrivateKeyMarker(logLine) {
		st.redactWithHMAC(logLine, st.entityLabel("private-key"), "signature", sb)
		return
	}

	// A diff body line carries its marker glued to the first token: "+" and
	// "-" are not token separators, so "+report.csv" reached the scorer as one
	// token and the marker contributed a character class to the class bonus
	// ("Traceback" scores 1.73, "+Traceback" 3.92 against a 3.6 threshold).
	// The marker is framing, not data: emit it verbatim and score the rest of
	// the line on its own (#192). At most two, for combined diffs (diff --cc).
	// Output stays byte-for-byte, so line counts and patch validity hold.
	//
	// The exception is a '+' that opens an international phone number: a
	// signature that ends with "+447700900123" on its own line lost the '+'
	// and the rest was a bare digit run, which no detector and no ^\+44 rule
	// sees. The last '+' stays with the line when a phone starts there, so
	// "+447700900123" is hidden as the same phone it is mid-line, and a diff
	// line that adds or removes one ("++44...", "-+44...") keeps its marker.
	if depth == 0 {
		n := 0
		for n < 2 && n < len(logLine) && (logLine[n] == '+' || logLine[n] == '-') {
			n++
		}
		if n > 0 && logLine[n-1] == '+' && startsWithInternationalPhone(logLine[n-1:]) {
			n--
		}
		if n > 0 && n < len(logLine) {
			sb.WriteString(logLine[:n])
			logLine = logLine[n:]
		}
	}

	// JSON lines are handled by the tokenizer itself (quotes, braces, colon
	// pairs) — deliberately no encoding/json parse here; see compact_json_test.go.
	st.scanCarved(logLine, sb, depth, segmentState{})
}

// scanCarved carves the cards, phones and identity numbers out of a line and
// scans what is left. state is where the first piece starts: empty at the
// start of a line, or the value slot of a sensitive key (see scanNamedValue).
func (st *configState) scanCarved(logLine string, sb *strings.Builder, depth int, state segmentState) {
	luhnRanges := dropPublicIDs(logLine, FindLuhnSequences(logLine))

	// Hybrid Validation: Reduce false positive Luhn matches if confidence threshold is strictly elevated
	if st.config.ConfidenceThreshold > 1.2 {
		var validLuhns []Range
		lowerLine := strings.ToLower(logLine)
		hasContext := strings.Contains(lowerLine, "card") || strings.Contains(lowerLine, "cc") || strings.Contains(lowerLine, "pan") || strings.Contains(lowerLine, "visa")
		if hasContext {
			validLuhns = luhnRanges
		}
		luhnRanges = validLuhns
	}

	// Telephone numbers are carved out of the line the same way as cards:
	// a phone is digits only, which entropy cannot tell from a timestamp,
	// and a grouped one (+49 170 1234567) spans several tokens.
	// Identity numbers under a key ("idNumber": "141638835") come from
	// the same pass.
	carves := mergeCarves(luhnRanges, findShapedNumbers(logLine))

	chunkStart := 0
	inQuote, quoteChar := false, rune(0)

	for _, cv := range carves {
		// A value carved out of a quoted string takes its quotes with it and
		// gets them back around the marker. Left in the segments on either
		// side, the opening quote of the value closed the string that comes
		// after the carve and the one after it opened another, so a JSON line
		// with a card or a phone in one field lost the quotes of the next
		// ({"phone": "+49 ...", "token": "x"} came back as "token":x).
		start, end := cv.Start, cv.End
		quote := byte(0)
		if start > 0 && end < len(logLine) && (logLine[start-1] == '"' || logLine[start-1] == '\'') && logLine[end] == logLine[start-1] {
			quote = logLine[start-1]
			start--
			end++
		}
		if start > chunkStart {
			safeSegment := logLine[chunkStart:start]
			inQuote, quoteChar = st.scanSegmentFrom(safeSegment, sb, depth, inQuote, quoteChar, state)
		}
		state = segmentState{}

		secret := logLine[cv.Start:cv.End]
		if quote != 0 {
			sb.WriteByte(quote)
		}
		// The operator's own rule names the value before the built-in
		// detector does, so a us_phone rule keeps its label on a number
		// the phone shape would also have found.
		if st.isSafeRegexWhitelisted(secret) {
			sb.WriteString(secret)
		} else if name, ok := st.customRuleName(secret); ok {
			st.redactWithHMAC(secret, name, "regex", sb)
		} else if cv.label != "" {
			st.redactWithHMAC(secret, st.entityLabel(cv.label), "signature", sb)
		} else {
			st.redactWithHMAC(secret, st.entityLabel("card"), "luhn", sb)
		}
		if quote != 0 {
			sb.WriteByte(quote)
		}

		chunkStart = end
	}

	if chunkStart < len(logLine) {
		safeSegment := logLine[chunkStart:]
		st.scanSegmentFrom(safeSegment, sb, depth, inQuote, quoteChar, state)
	}
}

// carve is a byte range of a line hidden as one value before tokenizing: a
// card number found by FindLuhnSequences (label ""), or a phone or an
// identity number found by findShapedNumbers.
type carve struct {
	Range
	label string
}

// mergeCarves joins the card ranges and the shaped numbers of a line in line
// order. Both lists are sorted and internally disjoint; where the two overlap
// the shaped number wins. A phone is found only with a '+', NANP punctuation
// or a phone key, and a 13-digit German number written +49... passes Luhn as
// a 13-digit Visa once in ten: hidden either way, but the label was a lie.
// The same goes for an identity number or a session id under its key.
func mergeCarves(cards []Range, nums []shapedNumber) []carve {
	if len(nums) == 0 && len(cards) == 0 {
		return nil
	}
	out := make([]carve, 0, len(cards)+len(nums))
	i, j := 0, 0
	for i < len(cards) || j < len(nums) {
		switch {
		case j >= len(nums):
			out = append(out, carve{Range: cards[i]})
			i++
		case i >= len(cards):
			out = append(out, carve{Range: nums[j].Range, label: nums[j].label})
			j++
		case nums[j].End <= cards[i].Start:
			out = append(out, carve{Range: nums[j].Range, label: nums[j].label})
			j++
		case cards[i].End <= nums[j].Start:
			out = append(out, carve{Range: cards[i]})
			i++
		default:
			// Overlap: drop the card, keep the shaped number.
			i++
		}
	}
	return out
}

// scanSegment implements a Quote-Aware Tokenizer.
// It iterates runes and respects " and ' bounds.
// scanSegment implements a Context-Aware & Quote-Aware Tokenizer.
// It handles: escaped quotes, spaces, and sensitive key tracking.
func (st *configState) scanSegment(segment string, sb *strings.Builder, depth int) {
	st.scanSegmentFrom(segment, sb, depth, false, 0, segmentState{})
}

// scanSegmentFrom is scanSegment starting inside a quoted string when inQuote
// is set (quoteChar is the quote to close), and reporting the quote state at
// the end of the segment. scanLine cuts a line at every card and phone it
// carves out; scanning the pieces with a fresh quote state each inverted the
// quoting of everything after a number inside a quoted request line, and the
// User-Agent that followed was hidden as a "quoted" value.
func (st *configState) scanSegmentFrom(segment string, sb *strings.Builder, depth int, inQuote bool, quoteChar rune, state segmentState) (bool, rune) {
	n := len(segment)
	start := 0
	seenInvalid := false // Track invalid UTF-8 sequence
	state.segment = segment

	// Manual Byte Loop for precise control and skipping
	i := 0
	for i < n {
		// Most bytes neither end a token nor start anything.
		if !inQuote {
			for i < n && innerByte[segment[i]] {
				i++
			}
		} else {
			for i < n && segment[i] < utf8.RuneSelf && segment[i] != '\\' && rune(segment[i]) != quoteChar {
				i++
			}
		}
		if i == n {
			break
		}
		r, width := utf8.DecodeRuneInString(segment[i:])
		if r == utf8.RuneError {
			if width == 1 {
				seenInvalid = true
			}
			i++
			continue
		}

		if inQuote {
			if r == '\\' {
				i += width
				if i < n {
					r2, w2 := utf8.DecodeRuneInString(segment[i:])
					if r2 == utf8.RuneError && w2 == 1 {
						seenInvalid = true
					}
					i += w2
				}
				continue
			}
			if r == quoteChar && (r != '\'' || apostropheCloses(segment, i+width)) {
				inQuote = false
			}
			i += width
			continue
		}

		// A single-quoted SQL literal that holds a JSON document ('{"error":
		// "Duplicate entry 'x@y' for key 'users.email'"}' in an INSERT of a
		// database dump) can carry single quotes of its own inside the JSON
		// strings. Read as plain quotes, the first inner one closed the
		// literal: the address after it passed, and the tail with the
		// closing "} was hidden as one value, which broke the JSON. The
		// literal ends at the quote right after the bracket that closes the
		// document, so it is one token, and the JSON inside is scanned as
		// JSON is anywhere else.
		if r == '\'' && i+1 < n && (segment[i+1] == '{' || segment[i+1] == '[') {
			if end := jsonDocumentEnd(segment, i+1); end > 0 && end < n && segment[end] == '\'' {
				i = end + 1
				continue
			}
		}
		if r == '"' || (r == '\'' && apostropheOpens(segment, i+width)) {
			inQuote = true
			quoteChar = r
			i += width
			continue
		}

		// An existing marker is one opaque value. '[' and ']' are separators,
		// so without this the scanner would see HIDDEN:key:abc123 as a
		// key:value pair and hide its tail again, nesting markers on every
		// pass over already-redacted text.
		if r == '[' && strings.HasPrefix(segment[i:], "[HIDDEN") {
			if end := strings.IndexByte(segment[i:], ']'); end != -1 {
				// Except a marker in the password slot of a URL
				// (postgres://app:[HIDDEN:x]@db/app): split there, the
				// host and path would be scored on their own as a new token.
				if i > start && strings.HasPrefix(segment[i+end+1:], "@") &&
					strings.HasSuffix(segment[start:i], ":") && strings.Contains(segment[start:i], "://") {
					i += end + 1
					continue
				}
				if i > start {
					token := segment[start:i]
					if seenInvalid {
						token = strings.ToValidUTF8(token, "\uFFFD")
					}
					state.at = start
					st.processAndAppend(token, sb, &state, depth)
				}
				sb.WriteString(segment[i : i+end+1])
				// The marker is the value the preceding key, context word
				// ("Error") or "Bearer" was waiting for, so it consumes them
				// exactly as the original token did on the first pass.
				state.valueWritten()
				state.afterMarker = true
				i += end + 1
				start = i
				seenInvalid = false
				continue
			}
		}

		if i > start && r != ' ' && r != '\t' && isSepRune(r) {
			if end := st.userinfoEnd(segment, start, i); end > 0 {
				i = end
				continue
			}
		}

		if r == '{' {
			if from, to, ok := st.keyedReference(segment, start, i, &state); ok {
				if from > start {
					token := segment[start:from]
					if seenInvalid {
						token = strings.ToValidUTF8(token, "\uFFFD")
					}
					state.at = start
					st.processAndAppend(token, sb, &state, depth)
				}
				sb.WriteString(segment[from:to])
				state.valueWritten()
				i, start = to, to
				seenInvalid = false
				continue
			}
		}

		// A literal "\r\n" is an escaped line break inside a request or
		// header dump (urllib3's "send: b'POST ...\r\nHost: ...\r\n'",
		// repr() of bytes). It separates two lines, so it separates two tokens:
		// glued to its neighbours it put the header name and the secret in one
		// token, and the two backslashes then made isPath call that token a
		// Windows path, so it was never scored. A Windows path holding "\r\n"
		// would need a folder named "r" followed by one starting with "n".
		if r == '\\' && strings.HasPrefix(segment[i:], `\r\n`) {
			if i > start {
				token := segment[start:i]
				if seenInvalid {
					token = strings.ToValidUTF8(token, "\uFFFD")
				}
				state.at = start
				st.processAndAppend(token, sb, &state, depth)
			}
			sb.WriteString(`\r\n`)
			i += 4
			start = i
			seenInvalid = false
			continue
		}

		// A chain of assignments in one token: the lines of a .env file in a
		// JSON string ("$ cat .env\nOPENAI_API_KEY=sk-...\nDEBUG=false") and
		// a form-urlencoded body with no '?' in front
		// (Login=tom&Password=x&RememberMe=true). The key=value splitter cut
		// such a token at its first '=' and took everything up to the next
		// '=' as a key name, so a secret between two assignments was written
		// out as the unscored half of "<secret>\nDEBUG" or
		// "<secret>&RememberMe". The separator before the next assignment
		// separates two tokens (see chainBoundary).
		if r == '&' || r == '\\' || r == '\n' {
			if w := chainBoundary(segment, start, i); w > 0 {
				if i > start {
					token := segment[start:i]
					if seenInvalid {
						token = strings.ToValidUTF8(token, "\uFFFD")
					}
					state.at = start
					st.processAndAppend(token, sb, &state, depth)
				}
				sb.WriteString(segment[i : i+w])
				i += w
				start = i
				seenInvalid = false
				continue
			}
		}

		if isSepRune(r) {
			if i == start {
				// A separator right after a marker: whatever follows is not
				// glued to it (see afterMarker in processAndAppend).
				state.afterMarker = false
				if (r == '(' || r == '[') && state.pendingContextSensitive {
					state.bracketAfterContext = true
				}
			}
			if i > start {
				token := segment[start:i]
				if seenInvalid {
					token = strings.ToValidUTF8(token, "\uFFFD")
				}
				state.at = start
				st.processAndAppend(token, sb, &state, depth)
			}
			sb.WriteRune(r)
			i += width
			start = i
			seenInvalid = false
		} else {
			i += width
		}
	}

	// Final token
	if start < n {
		token := segment[start:n]
		if seenInvalid {
			token = strings.ToValidUTF8(token, "\uFFFD")
		}
		state.at = start
		st.processAndAppend(token, sb, &state, depth)
	}
	return inQuote, quoteChar
}

// chainBoundary reports the width of the separator at segment[i] when it
// starts a new assignment inside the token that began at start, or 0. A
// line break - the two characters of a literal "\n", or a real one in a
// decoded JSON string - or a '&' counts when a field name and '=' follow it
// directly. The '&' also needs an assignment on its left and no URL there:
// maskURLParameters walks the parameters of a URL itself. A Windows path
// (C:\new\table) has no "name=" after its "\n".
func chainBoundary(segment string, start, i int) int {
	switch segment[i] {
	case '\\':
		if strings.HasPrefix(segment[i:], `\n`) && assignmentFollows(segment[i+2:]) {
			return 2
		}
	case '\n':
		if assignmentFollows(segment[i+1:]) {
			return 1
		}
	case '&':
		if i > start && assignmentFollows(segment[i+1:]) && isBareAssignment(segment[start:i]) {
			return 1
		}
	}
	return 0
}

// hasChainBoundary reports whether tok holds a chain of assignments that
// scanSegment would cut (see chainBoundary).
func hasChainBoundary(tok string) bool {
	for i := 0; ; i++ {
		j := strings.IndexAny(tok[i:], "&\\\n")
		if j < 0 {
			return false
		}
		i += j
		if chainBoundary(tok, 0, i) > 0 {
			return true
		}
	}
}

// assignmentFollows reports whether s starts with a field name directly
// followed by '=': a letter or '_', then letters, digits, '_', '.' or '-'.
func assignmentFollows(s string) bool {
	if len(s) < 2 || (!isASCIILetter(s[0]) && s[0] != '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '=':
			return true
		case isASCIILetter(c) || isASCIIDigit(c) || c == '_' || c == '.' || c == '-':
		default:
			return false
		}
	}
	return false
}

// isBareAssignment reports whether tok is a key=value token that is not part
// of a URL: it has an '=' and neither a '?' nor a scheme.
func isBareAssignment(tok string) bool {
	return strings.IndexByte(tok, '=') >= 0 && strings.IndexByte(tok, '?') < 0 && !strings.Contains(tok, "://")
}

// processTokenLogic analyzes a token and returns (processedString, isSensitiveKey).
// forcedSensitive: if true, treat this token as a Value that MUST be protected (skips MinLength).
// contextSensitive: if true, reduce entropy threshold (Context Aware).
// isValuePos: if true, this token MUST be a value (skiye key checks).
// autoQuote says the value belongs to a quoted key, so a hidden bare number
// or literal is written in quotes to keep the JSON valid; see processAndAppend.
func (st *configState) processTokenLogic(rawToken string, forcedSensitive bool, contextSensitive bool, isValuePos bool, autoQuote bool, overrideSensitivity bool, sb *strings.Builder, depth int) (isKey bool) {
	return st.processTokenClass(rawToken, nestedClassOf(rawToken), forcedSensitive, contextSensitive, isValuePos, autoQuote, overrideSensitivity, sb, depth)
}

// processTokenClass is processTokenLogic for a caller that has the class of
// rawToken already. The class of a token with structure may be anyClass (see
// nestedClassOf): below the first check it may only be used to skip a check.
func (st *configState) processTokenClass(rawToken string, class tokenClass, forcedSensitive bool, contextSensitive bool, isValuePos bool, autoQuote bool, overrideSensitivity bool, sb *strings.Builder, depth int) (isKey bool) {
	// Recursion bound: past the limit, score the remainder as one opaque
	// token instead of descending further (see maxTokenRecursionDepth).
	if depth > maxTokenRecursionDepth {
		st.processSingleToken(trimQuotes(rawToken), rawToken, forcedSensitive, contextSensitive, true, sb)
		return false
	}

	// Most tokens hold nothing that the steps below take apart.
	if !class.has(hasStructure | hasWide) {
		if !isValuePos && (st.isSensitiveKey(rawToken) || overrideSensitivity) {
			sb.WriteString(rawToken)
			return true
		}
		st.processClassifiedToken(rawToken, rawToken, class, forcedSensitive, contextSensitive, autoQuote, sb)
		return false
	}

	// A value between backslash-escaped quotes (\'lena@example.com\', how a
	// MySQL dump and a PHP or JSON-in-SQL string escape the quotes inside a
	// literal) is the value; the escapes are framing. Scored with them, an
	// address passed (its shape test saw \'lena@example.com\') and a forced
	// value was hidden with its quotes and backslashes. A value in backticks
	// (`us_rate_limits`, a MySQL identifier) is the same: the table name was
	// scored with its backticks and hidden whole.
	if pre, post, ok := escapedOrBacktickWrap(rawToken); ok {
		sb.WriteString(rawToken[:pre])
		inner := st.processTokenLogic(rawToken[pre:len(rawToken)-post], forcedSensitive, contextSensitive, isValuePos, false, overrideSensitivity, sb, depth+1)
		sb.WriteString(rawToken[len(rawToken)-post:])
		return inner
	}

	// A marker from an earlier pass is one opaque value; parsing it would read
	// [HIDDEN:abc123] as a key:value pair (see the same guard in scanSegment).
	// A value that reached here with a marker glued to more text, such as
	// [HIDDEN:abc123]( inside a quoted pair, goes back through the tokenizer,
	// which splits the marker off.
	if class.has(hasBracket) && strings.Contains(rawToken, "[HIDDEN") {
		// A URL whose password is a marker from an earlier pass (see the
		// same guard in scanSegment) goes to the URL handling, which keeps
		// the marker.
		if s, e, ok := urlPassword(rawToken); ok && isRedacted(rawToken[s:e]) {
			st.maskURLParameters(rawToken, sb, depth)
			return false
		}
		if isRedacted(trimQuotes(rawToken)) {
			sb.WriteString(rawToken)
			return false
		}
		if !strings.ContainsAny(rawToken, `"'`) {
			st.scanLine(rawToken, sb, depth+1)
			return false
		}
	}

	// A JSON string that carries escaped JSON or quoted text inside it
	// ("{\"password\": \"x\"}"). The pair splitters below look for the
	// closing quote without honouring backslash escapes, so they cut such a
	// token at the first \" and hid its tail together with the closing quote
	// and brace, which broke the line's JSON; with several inner fields the
	// secret leaked instead. Decode it, scan the text a reader would see, and
	// encode the result back. When nothing was hidden the token is written
	// byte for byte, so escapes are only normalised on lines that changed.
	if inner, ok := escapedJSONString(rawToken); ok {
		if forcedSensitive {
			sb.WriteByte('"')
			st.processSingleToken(inner, inner, true, contextSensitive, false, sb)
			sb.WriteByte('"')
			return false
		}
		var scanned strings.Builder
		st.scanLine(inner, &scanned, depth+1)
		if scanned.String() == inner {
			sb.WriteString(rawToken)
		} else {
			sb.WriteString(jsonQuote(scanned.String()))
		}
		return false
	}

	// A Python bytes literal (b'...' or b"..."), which is how urllib3 and
	// http.client log the raw request they send. The prefix hid the quotes
	// from the quoted-string handling below, and the colon pair splitter cut
	// the dump at its first header (b'Host: ...) instead, so nothing after it
	// was scored. Keep the prefix and scan the quoted part.
	//
	// The same literal is also how Python prints a dict of bytes
	// ({b'authorization': b'Basic ...'}, asgi request.headers). A value under a
	// sensitive key is hidden whole, like a quoted str value, but without the
	// prefix and quotes: before, it fell through to the key=value splitter,
	// which cut 'Basic <base64>=' on its padding and wrote the credential out
	// as an unscored key half. Binary data (b'0\x81\x9a...', a Kerberos key in
	// an LDAP modlist) is scored as one blob: its escapes, spaces and brackets
	// would otherwise cut it into short fragments that each pass on their own.
	if isBytesLiteral(rawToken) {
		inner := rawToken[2 : len(rawToken)-1]
		sb.WriteByte(rawToken[0])
		sb.WriteByte(rawToken[1])
		switch {
		case forcedSensitive:
			st.processSingleToken(inner, inner, true, contextSensitive, false, sb)
		case isEscapedBinary(inner):
			st.processBinaryBlob(inner, contextSensitive, sb)
		default:
			st.scanSegment(inner, sb, depth+1)
		}
		sb.WriteByte(rawToken[1])
		return false
	}

	// A quoted chain of assignments ("Login=tom&Password=x&RememberMe=true" as
	// a JSON value) reaches the pair splitters without passing the tokenizer,
	// which is where a chain is cut. Unwrap it and scan the content, so each
	// assignment is its own token. This comes before the URL branch: a .env
	// dump with a DATABASE_URL line in it holds "://" and went to the URL
	// handling whole, which hid the URL password and nothing else. A quoted
	// URL on its own has no chain boundary (see isBareAssignment), so it still
	// goes to the URL handling. A value under a sensitive key is hidden whole
	// further down, as before.
	// Both checks need a quote first, an '=' and a '&' or a line break, which
	// most tokens do not have; the cheap tests come first.
	if !forcedSensitive && class.has(hasEqual) && len(rawToken) > 0 && (rawToken[0] == '"' || rawToken[0] == '\'') && strings.ContainsAny(rawToken, "&\\\n") {
		if isBalancedQuoted(rawToken) {
			if inner := rawToken[1 : len(rawToken)-1]; strings.IndexByte(inner, rawToken[0]) < 0 && hasChainBoundary(inner) {
				sb.WriteByte(rawToken[0])
				st.scanSegment(inner, sb, depth+1)
				sb.WriteByte(rawToken[0])
				return false
			}
		}
		// The same chain as the value of a compact JSON pair
		// ({"content":"A=1\nB=2"}) is split here, key and value, so the value
		// reaches the check above. processColonPair would do that, but it
		// declines any token with "://" in it, and a .env dump has one on its
		// DATABASE_URL line.
		if k, v, ok := splitCompactPair(rawToken); ok && hasChainBoundary(v) {
			sb.WriteString(rawToken[:len(k)+2])
			sb.WriteByte(':')
			st.processTokenLogic(rawToken[len(k)+3:], st.isSensitiveKey(k) || overrideSensitivity, false, true, true, false, sb, depth+1)
			return false
		}
	}

	// A token with no scheme is a URL when it has a query: a '?' with a
	// name=value pair after it (/login?user=bob&password=x). A '?' with no
	// '=' after it is punctuation at the end of a value: password=Kaffee1977?
	// (godror's dpiConn_create debug line, leak-radar repo-risks 2026-10-05)
	// and password="Kaffee1977?" went to the URL handling, which found no
	// parameter and wrote them out whole, while password=Kaffee1977 was
	// hidden.
	if class.has(hasColon) && strings.Contains(rawToken, "://") || class.has(hasQuestion) && hasQueryShape(rawToken) {
		// A quoted phrase with a URL in it ("curl -H 'Authorization: Bearer
		// <key>' https://api/x" as a JSON value, msg="fetched https://... with
		// <key>") is text, not a URL: a URL has no spaces. It went to the URL
		// handling whole, which only looks at the query and the password, so
		// every other word passed unscored. Scan the content word by word
		// instead; the URL in it is then a token of its own and still reaches
		// this branch. A value under a sensitive key is hidden whole further
		// down, as before.
		if isQuotedText(rawToken) {
			if forcedSensitive {
				st.processSingleToken(trimQuotes(rawToken), rawToken, true, contextSensitive, isValuePos, sb)
				return false
			}
			sb.WriteByte(rawToken[0])
			st.scanSegment(rawToken[1:len(rawToken)-1], sb, depth+1)
			sb.WriteByte(rawToken[0])
			return false
		}
		// The same phrase as the value of a pair is one token with its key:
		// compact JSON ("command":"curl ... https://...") or logfmt
		// (msg="fetched https://... with <key>"). Split the key off, so the
		// value reaches the check above, under its key's sensitivity.
		if k, _, ok := splitCompactPair(rawToken); ok && isQuotedText(rawToken[len(k)+3:]) {
			sb.WriteString(rawToken[:len(k)+3])
			st.processTokenLogic(rawToken[len(k)+3:], st.isSensitiveKey(k) || overrideSensitivity, false, true, true, false, sb, depth+1)
			return false
		}
		if eq := strings.IndexByte(rawToken, '='); eq > 0 && !strings.ContainsAny(rawToken[:eq], "\"' :/?&") && isQuotedText(rawToken[eq+1:]) {
			sb.WriteString(rawToken[:eq+1])
			st.processTokenLogic(rawToken[eq+1:], st.isSensitiveKey(rawToken[:eq]) || overrideSensitivity, false, true, false, false, sb, depth+1)
			return false
		}
		st.maskURLParameters(rawToken, sb, depth)
		return false
	}

	if class.has(hasColon) && hasTelegramShape(rawToken) {
		// A Telegram bot token is the one signature with a colon in it. It is
		// hidden whole before processColonPair can cut it into an id and a
		// tail that no rule matches on its own. Every other signature reaches
		// the check in processSingleToken as before.
		if trimmed := trimQuotes(rawToken); matchSignature(trimmed) != "" {
			st.processSingleToken(trimmed, rawToken, forcedSensitive, contextSensitive, isValuePos, sb)
			return false
		}
		// A path with a signature secret in one of its segments
		// (/bot<id>:<token>/sendMessage) is written segment by segment, so
		// only the secret is hidden and the rest of the path stays readable.
		if strings.IndexByte(rawToken, '/') >= 0 && hasPathSignature(rawToken) {
			st.writeURLPath(rawToken, sb)
			return false
		}
	}

	// One complete ISO 8601 date-time is written as it is. The pair splitters
	// below cut it at its colons, and the seconds with a fraction and a zone
	// (31.478Z) scored as a secret on their own: "2026-09-27T14:15:31.478Z"
	// came back as "2026-09-27T14:15:[HIDDEN:...]" for about a third of random
	// timestamps, in JSON, after key= and at the start of a plain line. That is
	// the default time format of pino, winston and most JSON loggers. A value
	// under a sensitive key is hidden whole before this point, and a token that
	// only starts with a timestamp still goes through the splitters.
	if !forcedSensitive && class.has(hasColon) && isISO8601Timestamp(trimQuotes(rawToken)) {
		sb.WriteString(rawToken)
		return false
	}

	// Python's default log format (logging.basicConfig) writes
	// LEVEL:logger:message with no space, so the first word of the message
	// arrives glued to the prefix: "INFO:auth:User logged in". The colon
	// splitter read "auth" as the key of "User", and a logger named auth,
	// security, passport or app.token forced the first word of every message
	// it wrote ("INFO:auth:[HIDDEN:...] logged in", "DEBUG:app.auth:[HIDDEN]
	// session"). A logger name is a name, not a key: the prefix is written as
	// it is and the message is read as it would be on its own, so a key the
	// message starts with ("INFO:auth:Password: x", "DEBUG:root:password
	// hunter2") still forces its value and a plain word does not.
	if !forcedSensitive && class.has(hasColon) {
		if end := pythonLogPrefixEnd(rawToken); end > 0 {
			sb.WriteString(rawToken[:end])
			if end == len(rawToken) {
				return false
			}
			return st.processTokenLogic(rawToken[end:], false, contextSensitive, false, false, overrideSensitivity, sb, depth+1)
		}
	}

	// A compact JSON pair with a quoted value, "key":"value" with no space
	// after the colon, is one token. When the value held an '=' it went to
	// the key=value splitter first, which took everything up to that '=' as
	// the key half: {"password":"hunter2=x"} passed whole, {"password":"a=b"}
	// hid only b, and {"authorization":"Basic <base64>="} was cut at its
	// first space, so the closing quote moved and the JSON broke. The pair is
	// a colon pair; split it as one, and the value is then handled as any
	// quoted value under that key.
	if _, _, ok := splitCompactPair(rawToken); ok {
		if isKey, handled := st.processColonPair(rawToken, overrideSensitivity, sb, depth); handled {
			return isKey
		}
	}

	// A value forced by its key is one value, whatever punctuation it holds.
	// "password: abc:def", "secret: k1:v1" and a Qiniu credential after its
	// key ("accessToken: QBox <ak>:<signature>=", 9 of 90 random runs hidden
	// on 2.2.8) went to the colon splitter below, which read the value as a
	// key:value pair of its own and wrote the "key" half out unscored; the
	// same value in quotes ({"password": "abc:def"}) was already hidden
	// whole. An unquoted forced token with a ':' inside it is hidden whole
	// too. A ':' at the end is a separator, not part of the value ("key
	// <secret>: rejected", "DEBUG:app.auth:token: x" keep their colon), a URL
	// has gone to the URL handling above, and a token with only an '=' is a
	// pair of its own ("password= user=bob") and goes to processEqualPair,
	// which carries the force onto its value.
	if forcedSensitive && len(rawToken) > 1 && rawToken[0] != '"' && rawToken[0] != '\'' {
		if colon := strings.IndexByte(rawToken, ':'); colon > 0 && colon < len(rawToken)-1 {
			st.processSingleToken(rawToken, rawToken, true, contextSensitive, isValuePos, sb)
			return false
		}
	}

	// 1. Check for Key=Value (e.g. key=value)
	if class.has(hasEqual) {
		if isKey, handled := st.processEqualPair(rawToken, forcedSensitive, overrideSensitivity, sb, depth); handled {
			return isKey
		}
	}

	// 2. Check for Key:Value (e.g. "key": "value" or "key":value)
	// A full-width colon (U+FF1A) is the key separator of Chinese and
	// Japanese logs (密码：hunter2x, password：x). It was no separator at
	// all: the token was scored whole, so a weak value passed and a strong
	// one took the key into the marker with it. Split on it the way the
	// ASCII colon splits, when the token has no ASCII separator of its own.
	// The lead byte is checked first: this runs on every token.
	if i := strings.IndexByte(rawToken, fullWidthColon[0]); class.has(hasWide) && i > 0 && strings.HasPrefix(rawToken[i:], fullWidthColon) && !strings.ContainsAny(rawToken, ":=\"'") {
		key, val := rawToken[:i], rawToken[i+len(fullWidthColon):]
		keySensitive := st.isSensitiveKey(key) || overrideSensitivity
		st.writeKeyHalf(key, sb)
		sb.WriteString(fullWidthColon)
		if val == "" {
			return keySensitive
		}
		return st.processTokenLogic(val, keySensitive, false, true, false, false, sb, depth+1)
	}
	if class.has(hasColon) {
		if isKey, handled := st.processColonPair(rawToken, overrideSensitivity, sb, depth); handled {
			return isKey
		}
	}

	// 3. Single Token parsing (Value or Key)
	trimmed := trimQuotes(rawToken)

	// CRITICAL FIX: If we know we are in a Value position (e.g. after :),
	// do NOT treat this as a key, even if it looks like one.
	if !isValuePos {
		if st.isSensitiveKey(trimmed) || overrideSensitivity {
			sb.WriteString(rawToken)
			return true
		}
	}

	// Optimization Phase 3 Regression Fix / B9: if the token is a genuinely
	// quoted string, we must "unwrap" it and scan the specific content for
	// embedded secrets (e.g. JSON fields containing long error messages or
	// nested structures) instead of scoring the whole quoted blob as one
	// token. This applies whenever we're about to fall through to "process as
	// value" below — both when something upstream already knows we're in a
	// value position, AND when there was no key at all (a bare quoted phrase
	// at the top level, e.g. "contact alice@example.com" with nothing before
	// it) — not only the isValuePos==true case. Skipped when forcedSensitive,
	// since a forced value is redacted as one whole blob regardless.
	if !forcedSensitive && len(rawToken) >= 2 {
		first := rawToken[0]
		last := rawToken[len(rawToken)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			// Write opening quote
			sb.WriteByte(first)
			// Recursive scan of the inner content
			// This handles "Error: 1.2.3.4 failed" by splitting it into tokens
			if startsWithProductToken(trimmed) {
				st.scanUserAgent(trimmed, sb, depth+1)
			} else {
				st.scanSegment(trimmed, sb, depth+1)
			}
			// Write closing quote
			sb.WriteByte(last)
			return false
		}
	}

	// Not a key. Process as value. A hidden bare number or literal is quoted
	// only as the value of a quoted key, where it keeps a JSON value valid
	// ({"pin": 123456} -> {"pin": "[HIDDEN:x]"}); after a bare key (token:
	// 123456, a Python log line) and in prose ("password 123456") the quotes
	// would be text that was never there.
	st.processSingleToken(trimmed, rawToken, forcedSensitive, contextSensitive, autoQuote, sb)
	return false
}

// escapedJSONString reports whether tok is a double-quoted JSON string with an
// escaped quote inside, and returns its decoded content.
func escapedJSONString(tok string) (string, bool) {
	if len(tok) < 4 || tok[0] != '"' || tok[len(tok)-1] != '"' || !strings.Contains(tok, `\"`) {
		return "", false
	}
	var s string
	if err := json.Unmarshal([]byte(tok), &s); err != nil {
		return "", false
	}
	return s, true
}

// jsonQuote encodes s as a JSON string literal without HTML escaping, so a
// marker's brackets and a URL's & stay as they are.
func jsonQuote(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // encoding a string cannot fail
	return strings.TrimSuffix(b.String(), "\n")
}

func trimQuotes(s string) string {
	if len(s) < 2 {
		return s
	}
	if s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	if s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}

// isPaddedBase64Blob reports whether s is a long base64 payload whose only '='
// characters are its trailing padding. Such a token is not a key=value pair:
// splitting it on the padding emits the whole body as a "key", which is written
// out verbatim and never scored — which is why a padded blob survived while the
// same blob with the padding stripped was redacted by entropy.
// isPaddedBase64Token reports whether s is a base64 value with its '='
// padding: a body of base64 characters (standard or URL-safe alphabet) and
// one or two trailing '='. Unlike isPaddedBase64Blob it has no length floor,
// so it is only consulted where the token is already known to be a secret.
func isPaddedBase64Token(s string) bool {
	body := strings.TrimRight(s, "=")
	if len(body) < 2 || len(s)-len(body) > 2 || len(s)-len(body) == 0 {
		return false
	}
	return isBase64Body(body)
}

// isBase64Body reports whether s has only base64 characters (standard or
// URL-safe alphabet), with no padding.
func isBase64Body(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '/' && c != '-' && c != '_' {
			return false
		}
	}
	return s != ""
}

// isElidedBase64 reports whether s is a padded base64 value shortened with
// three dots in the middle, the way code prints a secret it means to hide
// (Python value[:30] + "..." + value[-20:]): a base64 head and tail of at
// least minElidedPart characters each, and one or two '=' of padding. The
// padding is not a key/value separator here either: split on it, the head
// and tail went out as a dotted "key", which is never scored, and the first
// thirty characters of a cookie stayed readable in 40 of 40 runs.
func isElidedBase64(s string) bool {
	if !strings.HasSuffix(s, "=") {
		return false
	}
	body := strings.TrimRight(s, "=")
	if len(s)-len(body) > 2 {
		return false
	}
	head, tail, ok := strings.Cut(body, "...")
	return ok && len(head) >= minElidedPart && len(tail) >= minElidedPart &&
		isBase64Body(head) && isBase64Body(tail)
}

// minElidedPart is the shortest head or tail isElidedBase64 accepts; a
// shorter one shows too little to be worth hiding, and "loading...done="
// is text.
const minElidedPart = 8

func isPaddedBase64Blob(s string) bool {
	if len(s) <= 64 || !strings.HasSuffix(s, "=") || strings.ContainsAny(s, "-_ \t\n") {
		return false
	}
	body := strings.TrimRight(s, "=")
	return len(s)-len(body) <= 2 && strings.IndexByte(body, '=') == -1
}

// isPaddedKeyMaterial reports whether s has the shape of an encoded key that
// is too short for isPaddedBase64Blob: a padded base64 token (standard or
// URL-safe alphabet) of whole 4-character groups, at least 24 characters (16
// bytes, a 128-bit key), whose body mixes upper case, lower case and digits.
// A Fernet key (44 characters, URL-safe) is the everyday case. Split on its
// padding, the body went out as a "key"; a body with a '-' or '_' then looked
// like a field name and was written verbatim, so the key passed in about 3 of
// 4 lines. Field names do not end in '=' with a length that is a multiple of
// four and mixed case plus digits, so they keep the key=value split.
func isPaddedKeyMaterial(s string) bool {
	if len(s) < 24 || len(s)%4 != 0 || !isPaddedBase64Token(s) {
		return false
	}
	var upper, lower, digit bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return upper && lower && digit
}

// processBinaryBlob scores the inside of a bytes literal that holds binary
// data as one token. Only the entropy score decides: the whitelists in
// processSingleToken read its backslashes as a Windows path, and a 0x20 byte
// prints as a space, which the space check takes for prose. A run of zero
// bytes or a short protocol header scores low and stays; random bytes (keys,
// ciphertext, hashes) score far above the threshold.
func (st *configState) processBinaryBlob(content string, contextSensitive bool, sb *strings.Builder) {
	cfg := st.config
	for _, rule := range cfg.SafeRegexes {
		if rule.Regexp.MatchString(content) {
			sb.WriteString(content)
			return
		}
	}
	if cfg.DisableEntropy {
		sb.WriteString(content)
		return
	}
	threshold := cfg.EntropyThreshold
	if contextSensitive {
		threshold -= 1.3
	} else if cfg.AdaptiveThreshold {
		if adaptiveThreshold, ready := globalBaseline.GetThreshold(); ready {
			threshold = adaptiveThreshold
		}
	}
	threshold *= cfg.ConfidenceThreshold
	if st.calculateComplexity(content) <= threshold {
		sb.WriteString(content)
		return
	}
	entityType := "entropy"
	if contextSensitive {
		entityType = "context"
	}
	st.redactWithHMAC(content, st.entityLabel(entityType), "entropy", sb)
}

// minBinaryEscapes is how many \xNN escapes make the inside of a bytes literal
// binary data rather than text with a stray byte in it. A random 16-byte key
// prints about ten of them.
const minBinaryEscapes = 4

// isEscapedBinary reports whether s, the inside of a Python bytes literal, is
// binary data: at least minBinaryEscapes \xNN escapes, and the bytes they
// spell are not UTF-8 text. Non-Latin text sent as bytes (b'\xd0\x9f\xd1\x80...')
// is all escapes too, but it decodes, and random bytes almost never do.
func isEscapedBinary(s string) bool {
	n := 0
	decoded := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			decoded = append(decoded, s[i])
			continue
		}
		if s[i+1] == 'x' && i+3 < len(s) && isHexByte(s[i+2]) && isHexByte(s[i+3]) {
			decoded = append(decoded, hexByteValue(s[i+2])<<4|hexByteValue(s[i+3]))
			n++
			i += 3
			continue
		}
		// \\, \', \n and the like are one character, so \\x41 is not a byte.
		decoded = append(decoded, s[i+1])
		i++
	}
	return n >= minBinaryEscapes && !utf8.Valid(decoded)
}

func hexByteValue(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// isBytesLiteral reports whether s is a whole Python bytes literal, b'...' or
// b"...".
func isBytesLiteral(s string) bool {
	return len(s) >= 3 && (s[0] == 'b' || s[0] == 'B') && (s[1] == '"' || s[1] == '\'') && s[len(s)-1] == s[1]
}

func isBalancedQuoted(s string) bool {
	if len(s) < 2 {
		return false
	}
	return (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0]
}

// isQuotedPhrase reports whether s is one quoted string with a space or a tab
// inside and no other quote of its own kind, the shape of a sentence or a
// shell command held in a JSON value or a logfmt msg="...".
func isQuotedPhrase(s string) bool {
	if !isBalancedQuoted(s) {
		return false
	}
	inner := s[1 : len(s)-1]
	return strings.ContainsAny(inner, " \t") && strings.IndexByte(inner, s[0]) < 0 && !startsWithProductToken(inner)
}

// isQuotedText reports whether the quoted string s with a URL in it is more
// than that URL and has to be scanned piece by piece: a phrase, or a
// connection string with settings after an address.
//
//	"Endpoint=sb://acme.example.net/;SharedAccessKey=..."
//	"jdbc:sqlserver://db:1433;user=app;password=..."
//
// A URL with a query is left to the URL handling.
func isQuotedText(s string) bool {
	if isQuotedPhrase(s) {
		return true
	}
	if !isBalancedQuoted(s) {
		return false
	}
	inner := s[1 : len(s)-1]
	if strings.IndexByte(inner, ';') < 0 || strings.IndexByte(inner, s[0]) >= 0 || strings.IndexByte(inner, '?') >= 0 {
		return false
	}
	for part := range strings.SplitSeq(inner, ";") {
		if eq := strings.IndexByte(part, '='); eq > 0 && isFieldNameBytes(part[:eq]) {
			return true
		}
	}
	return false
}

// isFieldNameBytes reports whether s is made of letters, digits, '_', '-' and
// '.' only.
func isFieldNameBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAlnumByte(s[i]) && !isKeySeparator(s[i]) {
			return false
		}
	}
	return true
}

// hasQueryShape reports whether token has a '?' with an '=' somewhere after
// it, the shape of a URL query without a scheme (/a?b=c, a=1?b=2). A '?' at
// the end of a value (password=x?) or before text with no '=' is not one.
func hasQueryShape(token string) bool {
	q := strings.IndexByte(token, '?')
	return q >= 0 && strings.IndexByte(token[q+1:], '=') >= 0
}

// startsWithProductToken reports whether s opens with a product/version token
// (Mozilla/5.0, AhrefsBot/6.1, curl/8.4.0), the shape of a User-Agent. A
// quoted User-Agent with a bot's URL in it stays with the URL handling, which
// leaves it as it is: scanned word by word, the bot names and versions in it
// (AhrefsBot/6.1;, MJ12bot/v1.4.8;) score as secrets.
func startsWithProductToken(s string) bool {
	i := 0
	for i < len(s) && (isAlnumByte(s[i]) || s[i] == '.' || s[i] == '_' || s[i] == '-') {
		i++
	}
	return i > 0 && i+1 < len(s) && s[i] == '/' && (s[i+1] >= '0' && s[i+1] <= '9' || s[i+1] == 'v')
}

// scanUserAgent scans a quoted User-Agent (a phrase that opens with a
// product/version token, see startsWithProductToken). Every product token in
// it (AhrefsBot/6.1, MJ12bot/v1.4.8, Mobile/11A465, CFNetwork/976,
// AppleWebKit/605.1.15) and an e-mail address inside its parenthesised
// comment (a bot's published contact, crawler@parsijoo.ir) is written as it
// is; the rest is scanned as any quoted phrase, so a secret in a User-Agent
// is still scored. Scanned as plain words, the product tokens scored as
// secrets: on 300 000 access-log lines 53 588 User-Agents carried a marker,
// most of them over a bot name, an iOS build or a WebKit version.
func (st *configState) scanUserAgent(ua string, sb *strings.Builder, depth int) {
	runStart, paren := 0, 0
	for i := 0; i < len(ua); {
		if ua[i] == ' ' || ua[i] == '\t' {
			i++
			continue
		}
		wordStart := i
		for i < len(ua) && ua[i] != ' ' && ua[i] != '\t' {
			i++
		}
		coreStart, coreEnd := wordStart, i
		for coreStart < coreEnd && ua[coreStart] == '(' {
			coreStart++
		}
		for coreEnd > coreStart && (ua[coreEnd-1] == ';' || ua[coreEnd-1] == ')' || ua[coreEnd-1] == ',') {
			coreEnd--
		}
		depthAtCore := paren + strings.Count(ua[wordStart:coreStart], "(")
		core := ua[coreStart:coreEnd]
		if isUserAgentProduct(core) || (depthAtCore > 0 && strings.IndexByte(core, '@') > 0 && isEmailAddress(core)) {
			if coreStart > runStart {
				st.scanSegment(ua[runStart:coreStart], sb, depth)
			}
			sb.WriteString(core)
			runStart = coreEnd
		}
		paren += strings.Count(ua[wordStart:i], "(") - strings.Count(ua[wordStart:i], ")")
		if paren < 0 {
			paren = 0
		}
	}
	if runStart < len(ua) {
		st.scanSegment(ua[runStart:], sb, depth)
	}
}

// isUserAgentProduct reports whether s is a User-Agent product token,
// name/version: a name of letters, digits, '.', '_' and '-' that starts with
// a letter (at most 40 bytes), a '/', and a version that starts with a digit
// or with v and a digit, made of letters, digits and . _ ~ + - (at most 24
// bytes): Mozilla/5.0, AhrefsBot/6.1, MJ12bot/v1.4.8, Mobile/11A465,
// SemrushBot/7~bl, AppleWebKit/605.1.15+. A version that starts with a
// letter (Build/R16NW) is not one.
func isUserAgentProduct(s string) bool {
	slash := strings.IndexByte(s, '/')
	if slash < 1 || slash > 40 || !isASCIILetter(s[0]) {
		return false
	}
	for i := 1; i < slash; i++ {
		if c := s[i]; !isAlnumByte(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	v := s[slash+1:]
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	if len(v) == 0 || len(v) > 24 || !isASCIIDigit(v[0]) {
		return false
	}
	for i := 1; i < len(v); i++ {
		if c := v[i]; !isAlnumByte(c) && c != '.' && c != '_' && c != '~' && c != '+' && c != '-' {
			return false
		}
	}
	return true
}

func isRedacted(content string) bool {
	return strings.HasPrefix(content, "[HIDDEN") && strings.HasSuffix(content, "]")
}

// customRuleName reports whether one of the operator's custom rules matches
// content, with the marker name to use: the rule's own name, or the "regex"
// entity label for an unnamed rule.
func (st *configState) customRuleName(content string) (string, bool) {
	cfg := st.config
	if cfg.CombinedCustomRegex == nil {
		return "", false
	}
	loc := cfg.CombinedCustomRegex.FindStringSubmatchIndex(content)
	if loc == nil {
		return "", false
	}
	for i := 0; i < len(cfg.CustomRegexNames); i++ {
		idx := 2 + (i * 2)
		if idx < len(loc) && loc[idx] != -1 && cfg.CustomRegexNames[i] != "" {
			return cfg.CustomRegexNames[i], true
		}
	}
	return st.entityLabel("regex"), true
}

func (st *configState) processSingleToken(content, original string, forcedSensitive bool, contextSensitive bool, autoQuote bool, sb *strings.Builder) {
	st.processClassifiedToken(content, original, classOf(content), forcedSensitive, contextSensitive, autoQuote, sb)
}

// processClassifiedToken is processSingleToken for a caller that has the class
// of content already.
func (st *configState) processClassifiedToken(content, original string, class tokenClass, forcedSensitive bool, contextSensitive bool, autoQuote bool, sb *strings.Builder) {
	// -1. Check Idempotency (Already Redacted). An empty value holds nothing
	// to hide: forced under a sensitive key (password=, token=&, "secret":"")
	// it used to become a marker, the hash of "", and a second scan of
	// password=[HIDDEN:x] then saw password= plus a marker and added another.
	if content == "" || isRedacted(content) {
		sb.WriteString(original)
		return
	}

	// The caller forces a value it knows is secret from its place (under a
	// sensitive key, after an auth scheme), and the counters report that as
	// "key". The UUID and base64 rules below force a value by its own shape,
	// which stays "entropy".
	strategy := "entropy"
	if forcedSensitive {
		strategy = "key"
	}

	// 0. Safety Whitelists (Static - Fastest)
	if !forcedSensitive && isSafeClass(content, class) {
		sb.WriteString(original)
		return
	}

	// Every field read below comes from the same explicitly-passed snapshot,
	// so a single token is never scored against a mix of two configs.
	cfg := st.config

	// 1. Whitelist Check: Safe Regexes.
	// No minimum-length gate: both lists are empty unless the operator
	// configured them, so a length check saves nothing on the default path and
	// only silences rules that were written for short tokens — `^ok$` or
	// `^[A-Z]{4}$` could never fire (B5).
	for _, rule := range cfg.SafeRegexes {
		if rule.Regexp.MatchString(content) {
			sb.WriteString(original)
			return
		}
	}

	// 2. Deterministic Check: Custom Regexes
	if cfg.CombinedCustomRegex != nil {
		if matchName, ok := st.customRuleName(content); ok {
			quoteChar := byte(0)
			if strings.HasPrefix(original, "\"") {
				quoteChar = '"'
			} else if strings.HasPrefix(original, "'") {
				quoteChar = '\''
			} else if autoQuote {
				lower := strings.ToLower(content)
				if isDigits(content) || lower == "true" || lower == "false" || lower == "null" {
					quoteChar = '"'
				}
			}

			if quoteChar != 0 {
				sb.WriteByte(quoteChar)
			}

			// Use hashed redaction for Custom Regex
			st.redactWithHMAC(content, matchName, "regex", sb)

			if quoteChar != 0 {
				sb.WriteByte(quoteChar)
			}
			return
		}
	} else {
		for _, rule := range cfg.CustomRegexes {
			if rule.Regexp.MatchString(content) {
				quoteChar := byte(0)
				if strings.HasPrefix(original, "\"") {
					quoteChar = '"'
				} else if strings.HasPrefix(original, "'") {
					quoteChar = '\''
				} else if autoQuote {
					lower := strings.ToLower(content)
					if isDigits(content) || lower == "true" || lower == "false" || lower == "null" {
						quoteChar = '"'
					}
				}

				if quoteChar != 0 {
					sb.WriteByte(quoteChar)
				}

				// Use hashed redaction for Custom Regex
				ruleName := rule.Name
				if ruleName == "" {
					ruleName = st.entityLabel("regex")
				}
				st.redactWithHMAC(content, ruleName, "regex", sb)

				if quoteChar != 0 {
					sb.WriteByte(quoteChar)
				}
				return
			}
		}
	}

	// password: "${DB_PASSWORD}" names a variable and holds no secret. Code
	// stands without quotes: password = config.db_password.
	if forcedSensitive && (st.isReference(content) || content == original && st.isCodeValue(content)) {
		sb.WriteString(original)
		return
	}

	// 2.5 Deterministic Check: built-in secret signatures. Runs after the user's
	// own rules (so a custom rule or a safe rule still wins) but before the
	// length, space and entropy heuristics, because a valid-format token with a
	// low-entropy body — AKIA followed by sixteen A's — is a real key that the
	// threshold would let through.
	// An e-mail address is hidden by its shape, whatever its score, the same
	// way. A trailing '.' or ',' is sentence punctuation and stays outside
	// the marker.
	label := matchSignature(content)
	trail := ""
	if label == "" && strings.IndexByte(content, '@') > 0 {
		body := content
		if n := len(body); n > 1 && (body[n-1] == '.' || body[n-1] == ',') {
			body, trail = body[:n-1], body[n-1:]
		}
		if isEmailAddress(body) {
			label, content = "email", body
		} else {
			trail = ""
		}
	}
	if label != "" {
		quoteChar := byte(0)
		if strings.HasPrefix(original, "\"") {
			quoteChar = '"'
		} else if strings.HasPrefix(original, "'") {
			quoteChar = '\''
		}
		if quoteChar != 0 {
			sb.WriteByte(quoteChar)
		}
		st.redactWithHMAC(content, st.entityLabel(label), "signature", sb)
		sb.WriteString(trail)
		if quoteChar != 0 {
			sb.WriteByte(quoteChar)
		}
		return
	}

	// What is left is judged by its look: length, shape and score.
	if cfg.DisableEntropy && !forcedSensitive {
		sb.WriteString(original)
		return
	}

	// 3. Heuristics Check (Length & Spaces)
	if !forcedSensitive {
		if len(content) < cfg.MinSecretLength {
			sb.WriteString(original)
			return
		}
		if strings.Contains(content, " ") {
			sb.WriteString(original)
			return
		}
	}

	// 3.5 Hybrid Validation (Confidence & Pattern Skipping)
	if !forcedSensitive {
		// Skip UUIDs if they lack specific keyword context
		if isUUID(content) {
			if !contextSensitive {
				sb.WriteString(original)
				return
			} else {
				// We have a direct context keyword for this UUID. Force redact it instead of delegating to complexity score
				forcedSensitive = true
			}
		}

		// A long, clean, padded base64 blob is a payload — a token, a key, an
		// encoded document — far more often than it is something safe to keep,
		// so at the default confidence it is a reason to redact rather than to
		// skip (F3). Raising ConfidenceThreshold above 1.2 is a request for
		// fewer redactions, and there it keeps the old skip: the same boundary
		// the Luhn card-context gate uses, and the one TestFalsePositives
		// asserts at 1.5.
		if len(content) > 64 && strings.HasSuffix(content, "=") && !strings.ContainsAny(content, "-_ \t\n") {
			if contextSensitive || cfg.ConfidenceThreshold <= 1.2 {
				forcedSensitive = true
			} else {
				sb.WriteString(original)
				return
			}
		}
	}

	// 4. Complexity Score
	score := st.classComplexity(content, class)
	// A word that closes a sentence (Tuesday. Friday! Thursday?) is scored
	// without the punctuation. Nothing but the verdict changes: a word that
	// is hidden anyway keeps the punctuation inside the marker, as before.
	if !forcedSensitive && !contextSensitive {
		if word := st.sentenceEndWord(content); word != "" {
			score = st.calculateComplexity(word)
		}
	}
	threshold := cfg.EntropyThreshold
	if forcedSensitive {
		threshold = 1.0
	} else if contextSensitive {
		threshold -= 1.3
	} else if cfg.AdaptiveThreshold {
		if adaptiveThreshold, ready := globalBaseline.GetThreshold(); ready {
			threshold = adaptiveThreshold
		}
	}

	// Apply Hybrid Confidence Threshold
	// High confidence threshold (e.g. 1.2) means the score must exceed baseline * 1.2
	threshold *= cfg.ConfidenceThreshold

	// An id in the exact format of a known program (blk_…, attempt_…,
	// req-<uuid>) is no secret, on an ERROR line either, and neither is a
	// memory address.
	if !forcedSensitive && score > threshold && (isPublicID(content) || isMachineValue(content)) {
		sb.WriteString(original)
		return
	}

	// A name printed by a program (QuorumCnxManager$Listener@493) is scored word
	// by word. Asked only here, so a token under the threshold costs nothing.
	if !forcedSensitive && !contextSensitive && score > threshold {
		if s, ok := st.printedNameComplexity(content); ok {
			score = s
		}
	}

	// If it is explicitly forced by a sensitive key context, we bypass the entropy threshold.
	if forcedSensitive || score > threshold {
		quoteChar := byte(0)
		if strings.HasPrefix(original, "\"") {
			quoteChar = '"'
		} else if strings.HasPrefix(original, "'") {
			quoteChar = '\''
		} else if autoQuote {
			lower := strings.ToLower(content)
			if isDigits(content) || lower == "true" || lower == "false" || lower == "null" {
				quoteChar = '"'
			}
		}

		if quoteChar != 0 {
			sb.WriteByte(quoteChar)
		}
		entityType := "entropy"
		if forcedSensitive {
			entityType = "key"
		} else if contextSensitive {
			entityType = "context"
		}
		st.redactWithHMAC(content, st.entityLabel(entityType), strategy, sb)
		if quoteChar != 0 {
			sb.WriteByte(quoteChar)
		}
		return
	}

	// Token SAFE
	if !forcedSensitive && cfg.AdaptiveThreshold {
		globalBaseline.Update(score)
	}

	sb.WriteString(original)
}

func (st *configState) processEqualPair(rawToken string, forcedSensitive bool, overrideSensitivity bool, sb *strings.Builder, depth int) (isKey bool, handled bool) {
	idx := strings.IndexByte(rawToken, '=')
	if idx == -1 {
		return false, false
	}
	// Base64 padding is not a key/value separator — let the token through to
	// single-token scoring, which is where the base64 rule lives.
	if isPaddedBase64Blob(rawToken) || isElidedBase64(rawToken) || isPaddedKeyMaterial(rawToken) {
		return false, false
	}
	// The caller already knows this token is a secret (it sat under a
	// sensitive key or after an auth scheme). Base64 padding on it is not a
	// separator either: "Authorization: Basic bGVuYTpqcjBYUWdVaVpSRjM=" was
	// split into an unscored key half and an empty value, and the credential
	// passed whenever its body scored below the threshold.
	if forcedSensitive && isPaddedBase64Token(rawToken) {
		return false, false
	}
	// Handle quoted strings: "key=value". Require a *matching* closing quote —
	// entering this branch on a leading quote alone re-wraps unbalanced input
	// and invents quote characters that were not present (B3), e.g.
	// `data="key=value` -> `data=""key=...`. Unbalanced tokens fall through to
	// the unquoted branch below.
	if len(rawToken) >= 2 && (rawToken[0] == '"' || rawToken[0] == '\'') &&
		rawToken[len(rawToken)-1] == rawToken[0] {
		quote := string(rawToken[0])
		trimmed := trimQuotes(rawToken)

		// Same guard as the one on the raw token, applied to the quoted content:
		// base64 padding is not a separator, and re-parsing on it hands the
		// body back as an unscored "key".
		if isPaddedBase64Blob(trimmed) || isElidedBase64(trimmed) || isPaddedKeyMaterial(trimmed) {
			sb.WriteString(quote)
			st.processSingleToken(trimmed, trimmed, forcedSensitive, false, false, sb)
			sb.WriteString(quote)
			return false, true
		}

		tIdx := strings.IndexByte(trimmed, '=')
		if tIdx != -1 {
			// The caller already knows this whole value is secret (it sat under
			// a sensitive key). Re-parsing it into key=value here would hand
			// half of it back unredacted, so hide it as one blob instead (B7).
			if forcedSensitive {
				sb.WriteString(quote)
				st.processSingleToken(trimmed, trimmed, true, false, false, sb)
				sb.WriteString(quote)
				return false, true
			}

			// Logic: key is trimmed[:tIdx], val is trimmed[tIdx+1:]
			key := trimmed[:tIdx]
			val := trimmed[tIdx+1:]

			// A key half with a space or another separator in it is not a
			// key: the quotes hold a phrase with a pair somewhere inside
			// ("auth failed token=<secret> user=bob", a JSON message or a
			// logfmt msg="..."). Taken as a key, the whole phrase up to the
			// first '=' was written out unscored, and the secret in it with
			// it. Scan the phrase word by word, as a quoted value without an
			// '=' already is; each pair in it is then split on its own.
			if strings.IndexFunc(key, isSepRune) != -1 {
				sb.WriteString(quote)
				if startsWithProductToken(trimmed) {
					st.scanUserAgent(trimmed, sb, depth+1)
				} else {
					st.scanSegment(trimmed, sb, depth+1)
				}
				sb.WriteString(quote)
				return false, true
			}

			keySensitive := st.isSensitivePairKey(key) && !st.isPlainUnderFieldKey(key, val) || overrideSensitivity

			sb.WriteString(quote)
			st.writeKeyHalf(key, sb)
			sb.WriteRune('=')
			if keySensitive {
				st.processSingleToken(val, val, true, false, false, sb)
			} else {
				// A value that holds another pair after a separator (a Cookie
				// header's "session=<v>; theme=dark", a phrase "a=1 b=2"):
				// handed to processTokenLogic as one token, it was split on
				// its own '=' and "<v>; theme" became a key half that read as
				// a field name, so the secret in front of the separator was
				// written out while the same list unquoted, or with the
				// secret last, hid it. Scan such a value word by word, the
				// way a key half with a separator is above; each pair in it
				// is then split on its own.
				if (strings.Contains(val, "=") || strings.Contains(val, ":")) && strings.IndexFunc(val, isSepRune) != -1 {
					st.scanLine(val, sb, depth+1)
				} else if strings.Contains(val, "=") || strings.Contains(val, ":") {
					// Optimization Phase 3 Fix: "data=key=val"
					// If the value itself looks like a KV pair, recurse!
					// Only do this if it contains separators.
					// We need to call processTokenLogic again on the value.
					// Pass false for forcedSensitive since the parent key wasn't sensitive.
					// Pass overrideSensitivity (likely false here).
					// Depth-bounded: processTokenLogic stops descending past
					// maxTokenRecursionDepth.
					st.processTokenLogic(val, false, false, false, false, overrideSensitivity, sb, depth+1)
				} else {
					// Recursive scan for non-sensitive keys (e.g. "data=key=val")
					st.scanLine(val, sb, depth+1)
				}
			}
			sb.WriteString(quote)

			return keySensitive && val == "", true
		}
		// Fallthrough to single token processing
	} else {
		// Unquoted Key=Value
		key := rawToken[:idx] // Up to =
		val := rawToken[idx+1:]

		keySensitive := st.isSensitivePairKey(key) && !st.isPlainUnderFieldKey(key, val) || overrideSensitivity ||
			(isSessionKey(key) && st.isSessionTokenValue(val))

		st.writeKeyHalf(key, sb)
		sb.WriteRune('=')

		if containsSep := strings.Contains(val, "=") || strings.Contains(val, ":"); containsSep && !keySensitive {
			// Recursive handling for "data=key=val" where "data" is safe.
			st.processTokenLogic(val, false, false, false, false, overrideSensitivity, sb, depth+1)
		} else if isBalancedQuoted(val) || isBytesLiteral(val) {
			// A quoted value keeps its inner spaces, so processSingleToken's
			// space heuristic would wave the whole blob through and a secret
			// inside `msg="user 42 token <secret>"` would survive. Route it
			// through the same isValuePos re-tokenize path processColonPair
			// uses, which unwraps the quotes and scores each word on its own
			// (B15; B9 fixed only the colon path). A bytes literal
			// (password=b'...') goes the same way, so its b'' stays.
			st.processTokenLogic(val, keySensitive, false, true, false, false, sb, depth+1)
		} else {
			st.processSingleToken(val, val, keySensitive, false, false, sb)
		}

		return keySensitive && val == "", true
	}
	return false, false
}

// pythonLogLevels are the level names Python's logging module prints first
// in its default format, LEVEL:logger:message.
var pythonLogLevels = map[string]bool{
	"DEBUG": true, "INFO": true, "WARNING": true, "WARN": true, "ERROR": true,
	"CRITICAL": true, "FATAL": true, "TRACE": true, "NOTICE": true,
}

// pythonLogPrefixEnd reports where the message starts in a token of the
// shape LEVEL:logger:message: a level name in capitals, a colon, a logger
// name (a dotted identifier such as root, app.auth, huawei_lte_api.Connection,
// uvicorn-access) and a second colon. It returns the index after that colon,
// or 0 when the token has not got this shape. The level is checked first, as
// this runs on every token with a colon in it.
func pythonLogPrefixEnd(tok string) int {
	colon := strings.IndexByte(tok, ':')
	if colon < 4 || colon > 8 || !pythonLogLevels[tok[:colon]] {
		return 0
	}
	i := colon + 1
	if i >= len(tok) || (!isASCIILetter(tok[i]) && tok[i] != '_') {
		return 0
	}
	for i < len(tok) {
		c := tok[i]
		if c == ':' {
			return i + 1
		}
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '_' && c != '.' && c != '-' {
			return 0
		}
		i++
	}
	return 0
}

// isSensitivePairKey reports whether the key half of a key=value pair is
// sensitive. A key glued to a log prefix with colons (INFO:root:password=...,
// Python's default log format) is also judged by the name after its last
// colon: the whole string is long and mixed enough for the entropy guard in
// isSensitiveKey to take it for a random token, so the value went unforced
// (x:password=... was hidden, INFO:root:password=... was not).
func (st *configState) isSensitivePairKey(key string) bool {
	if st.isSensitiveKey(key) {
		return true
	}
	if i := strings.LastIndexByte(key, ':'); i >= 0 && i+1 < len(key) {
		return st.isSensitiveKey(key[i+1:])
	}
	return false
}

// writeKeyHalf writes the key side of a key=value pair. A key that looks like a
// field name (request_id, userAgent, payment.authorised, HTTP) is written as
// is, unless it matches a secret signature; anything else goes through the
// same single-token path as a value, so `<secret>=x` is no longer a way past
// the scanner (B19). Scoring every key is not an option: snake_case field
// names sit right on the entropy threshold (context_id scores 3.622 against
// 3.600) and would be hidden by the hundred.
func (st *configState) writeKeyHalf(key string, sb *strings.Builder) {
	if key == "" || (looksLikeFieldName(key) && matchSignature(key) == "") {
		sb.WriteString(key)
		return
	}
	st.processSingleToken(key, key, false, false, false, sb)
}

// looksLikeFieldName reports whether a key has the shape of a field name
// rather than of a random token: it contains a '_', '-', '.' or ':'
// separator, or a '&', ';' or '%' (the tail of a query chain such as
// rows=10&page=1, or a URL-encoded one such as height=30%20src=, where the
// "key" is "10&page" or "30%20src" and was always written out as is), or
// it is a run of words - lower, UPPER, camelCase or PascalCase - with at most
// a trailing run of digits (http2, sha256), or a strict camelCase name with a
// short number inside a word (krb5KeyVersionNumber, s3BucketName). Letters are
// judged by Unicode class, so a Cyrillic word counts as a word too.
func looksLikeFieldName(key string) bool {
	if strings.ContainsAny(key, "_-.:&;%") {
		return true
	}
	first := true
	digits := false
	for _, r := range key {
		switch {
		case unicode.IsDigit(r):
			if first {
				return false
			}
			digits = true
		case unicode.IsLetter(r):
			if digits {
				return isCamelCaseWithDigits(key)
			}
		default:
			return false
		}
		first = false
	}
	return true
}

// hasPasswordAbbrevComponent reports whether a key has "pw" as one of its
// components, or "pwd" as one component of several. Components are split
// on '_', '-', '.', ':' and on a lower-to-upper case change (dbPwd, smtpPw).
// Only a whole component counts, and the caller also requires the key to
// have the shape of a field name: a suffix rule turned a random token that
// happens to end in "pw" (criQ4E7sKZcFo8yzBMpw) into a key and stopped
// scoring it, and the camelCase split alone did the same to
// Dtt9WCxU5HefboTFrvzrPw. The F6 corpus test caught both.
func hasPasswordAbbrevComponent(key string) bool {
	// A product code or a path segment with digits (DEM-341C0K-PW in a URL
	// path on the access-log corpus) is not a field name; as a bare "key" it
	// would force the token after it. A password key has no digits and at
	// most three components (db_pw, smtp_admin_pwd).
	if len(key) < 2 || strings.ContainsAny(key, "/0123456789") || strings.Count(key, "_")+strings.Count(key, "-")+strings.Count(key, ".") > 2 {
		return false
	}
	parts := 0
	found := false
	start := 0
	flush := func(end int) {
		if end <= start {
			return
		}
		parts++
		part := key[start:end]
		switch {
		case strings.EqualFold(part, "pw"):
			found = true
		case strings.EqualFold(part, "pwd"):
			if parts > 1 || end < len(key) {
				found = true
			}
		}
	}
	prevLower := false
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c == '_' || c == '-' || c == '.' || c == ':':
			flush(i)
			start = i + 1
			prevLower = false
		case c >= 'A' && c <= 'Z' && prevLower:
			flush(i)
			start = i
			prevLower = false
		default:
			prevLower = c >= 'a' && c <= 'z'
		}
	}
	flush(len(key))
	return found
}

// isCamelCaseWithDigits reports whether key is a camelCase name whose words
// may end in up to three digits: krb5KeyVersionNumber, s3BucketName,
// http2Enabled, x509Cert. Each word is at most one capital followed by
// lowercase letters, and at most two words carry an inner number. A random
// token almost never has that shape: on 20 000 random base62 tokens of 24
// characters, those taken for field names rose only from 383 to 405, while
// allowing any digit before a capital would have taken 1 071.
func isCamelCaseWithDigits(key string) bool {
	inner := 0
	for i, n := 0, len(key); i < n; {
		if key[i] >= 'A' && key[i] <= 'Z' {
			i++
		}
		lower := i
		for i < n && key[i] >= 'a' && key[i] <= 'z' {
			i++
		}
		if i == lower {
			return false
		}
		d := i
		for i < n && key[i] >= '0' && key[i] <= '9' {
			i++
		}
		if i-d > 3 {
			return false
		}
		if i > d && i < n {
			// A number inside the name ends a word: the next one starts
			// with a capital (krb5Key), which a run of lowercase letters
			// and digits (k3j9x2ab) never does.
			if key[i] < 'A' || key[i] > 'Z' {
				return false
			}
			if inner++; inner > 2 {
				return false
			}
		}
	}
	return true
}

func (st *configState) processColonPair(rawToken string, overrideSensitivity bool, sb *strings.Builder, depth int) (isKey bool, handled bool) {
	if strings.Contains(rawToken, "://") {
		return false, false // URL-like
	}
	// Fix: Only split on colon if it's NOT inside quotes
	// e.g. "Error: msg" -> Should NOT split
	// "key": val -> Should split (colon after quote)

	idx := -1
	if strings.HasPrefix(rawToken, "\"") || strings.HasPrefix(rawToken, "'") {
		// Quoted token: Find end quote
		quote := rawToken[0]
		// Find closing quote starting from index 1
		endQ := strings.IndexByte(rawToken[1:], quote)
		if endQ != -1 {
			realEnd := endQ + 1
			// Check if colon is after the closing quote
			// e.g. "key":
			rest := rawToken[realEnd+1:]
			colIdx := strings.IndexByte(rest, ':')
			if colIdx != -1 {
				idx = realEnd + 1 + colIdx
			}
		} else {
			// Unbalanced quote: treat as a normal (unquoted) string.
			idx = strings.IndexByte(rawToken, ':')
		}
	} else {
		idx = strings.IndexByte(rawToken, ':')
	}

	if idx != -1 {
		if isImage(rawToken) {
			sb.WriteString(rawToken)
			return false, true
		}

		keyRaw := rawToken[:idx]
		val := rawToken[idx+1:]

		key := trimQuotes(keyRaw)
		keySensitive := st.isSensitiveKey(key) && !st.isPlainUnderFieldKey(key, val) || overrideSensitivity ||
			(isSessionKey(key) && st.isSessionTokenValue(trimQuotes(val)))

		// Recursively process val? Val might be empty if "key:"
		if val == "" {
			// An e-mail address in front of the colon is data, not a field
			// name: "reset key for user 'lena@example.com': 543963", "user
			// lena@example.com: login failed", a JSON object keyed by address.
			// The key half of a colon pair is written out unscored, so the
			// shape rule never saw it. Hide it the way it is hidden anywhere
			// else, quotes kept. With a value after the colon the token is as
			// likely an scp target (git@github.com:org/repo.git) and is left
			// as it was.
			if strings.IndexByte(key, '@') > 0 && (keyRaw == key || isBalancedQuoted(keyRaw)) && isEmailAddress(key) {
				st.processSingleToken(key, keyRaw, false, false, false, sb)
				sb.WriteByte(':')
				return keySensitive, true
			}
			// A bare token in front of the colon that does not have the shape
			// of a field name is as likely a value as a key: "key <secret>:
			// rejected", "token <hex>: not found", the Go and Rust error form
			// "for key <secret>: reason". Judge it the way the key half of
			// key=value is judged (see writeKeyHalf): a field name is written
			// as it is, anything else is scored. A 12-character hex id is left
			// alone: it is how docker pull and docker build name a layer on
			// every progress line (3f4e5d6c7b8a: Pull complete).
			if keyRaw == key && !keySensitive && (len(key) != 12 || !isHexString(key)) {
				st.writeKeyHalf(key, sb)
				sb.WriteByte(':')
				return false, true
			}
			sb.WriteString(rawToken)
			return keySensitive, true
		}

		// <e-mail>:<password> is how a credential pair is written in a log
		// line or a leaked dump ("login lena@example.com:hunter2 failed",
		// creds=lena@example.com:Winter7413#), and it came back unchanged,
		// address and password both: the e-mail shape never sees a key half,
		// and #264 left the pair alone because git@github.com:org/repo.git
		// has the same shape. The value tells the two apart: a path (a '/',
		// a leading '~', a .git suffix, a file name) or a port (digits only)
		// makes it an scp target, which stays; anything else after a bare
		// address is a password, and both halves are hidden. A quoted
		// address is a JSON object keyed by e-mail and is not touched here.
		if keyRaw == key && strings.IndexByte(key, '@') > 0 && isEmailAddress(key) && !isSCPTarget(val) {
			st.processSingleToken(key, keyRaw, false, false, false, sb)
			sb.WriteByte(':')
			st.processSingleToken(val, val, true, false, false, sb)
			return false, true
		}

		sb.WriteString(keyRaw) // Write original key (with quotes)
		sb.WriteRune(':')
		if !keySensitive && isContentDigest(val, key) && !st.matchesCustomRule(val) {
			sb.WriteString(val)
			return false, true
		}
		// Route through processTokenLogic's isValuePos handling instead of
		// calling processSingleToken directly: a quoted multi-word value (e.g.
		// compact JSON with no space after ':') must be unwrapped and
		// re-tokenized so an embedded secret is scored on its own, the same way
		// it already is when whitespace follows the colon (B9).
		inner := st.processTokenLogic(val, keySensitive, false, true, keyRaw != "" && (keyRaw[0] == '"' || keyRaw[0] == '\''), false, sb, depth+1)

		// The value was consumed right here, so the pair is complete and the
		// next token is not its value. Reporting this key would force-redact that
		// next token: in compact JSON {"password":"x","query":"a=b"} the
		// neighbour "query":"a=b" was hidden whole, key included, and the line
		// stopped being valid JSON.
		//
		// The one thing still pending is a key that the consumed part itself
		// ends in. Python's default log format glues the message to its prefix
		// (DEBUG:pkg.module:Password: <value>), so the prefix and the key arrive
		// as one token and the inner call is the one that sees "Password:".
		// Dropping its answer sent the value on unforced, and a word-like
		// password passed. The inner call reports a key only for a sensitive
		// name with an empty value, so a complete pair still returns false.
		return inner, true
	}
	return false, false
}

func (st *configState) isSensitiveKey(key string) bool {
	// 1. Substring match against the sensitive-key list, ignoring case, in
	// one pass over the key (keymatcher.go). k is the lowercased key, which
	// the matcher makes only for a key with a non-ASCII byte and the rest of
	// this function only when a match needs it.
	found, k := st.keyMatcher.find(key)
	// author, keycode and AssignedMaps only contain a sensitive word.
	if found && !st.secretWordIsOrdinary(key) {
		if k == "" {
			k = strings.ToLower(key)
		}
		// Fast reject for 'public_key' or 'pubkey' or 'pub_key'
		if strings.Contains(k, "pub") && strings.Contains(k, "key") {
			return st.matchesKeyPattern(key) && isWrittenAsName(key)
		}

		// Safety check: High entropy strings (likely secrets) should not be treated as keys
		// even if they contain the word "secret" or "key".
		if len(key) > 15 && st.calculateComplexity(key) > st.config.EntropyThreshold && !st.isWordsSecretName(k) && !endsInSecretWords(key) {
			// The user's own pattern still counts when the key is written as
			// a name. It may be as broad as "key", so it must not turn a
			// random token that contains the word into a name, since a name
			// is written out.
			return st.matchesKeyPattern(key) && isWrittenAsName(key)
		}
		// A key that describes tokens (prompt_tokens, token_type) holds no
		// token; only the user's own pattern below can still make it
		// sensitive.
		if !st.isTokenDescriptorKey(key, k) {
			return true
		}
	}

	// The short forms of "password": PW:maple248, db_pw=..., dbPwd: ...,
	// smtp_pwd=.... Too short for the substring list ("pw" sits inside
	// shipway, mapwidth, httpwrapper), so they are matched as whole
	// components of the key. A bare pwd/PWD alone is the shell's working
	// directory (PWD=/home/lena in every environment dump) and stays a
	// plain key.
	if k == "" {
		k = key // ASCII: containsFoldPW folds the case itself
	}
	if containsFoldPW(k) && looksLikeFieldName(key) && hasPasswordAbbrevComponent(key) {
		return true
	}

	// 2. The user's own patterns.
	return st.matchesKeyPattern(key)
}

// matchesKeyPattern reports whether key matches PII_SENSITIVE_KEY_PATTERNS,
// compiled as one case-insensitive regex.
func (st *configState) matchesKeyPattern(key string) bool {
	return st.sensitiveRegex != nil && st.sensitiveRegex.MatchString(key)
}

// tokenCounterWords are the words that stand next to the plural "tokens" in
// the usage counters and limits of a language-model API (prompt_tokens,
// cache_read_input_tokens, max_tokens_to_sample, tokens_per_second). The list
// is closed on purpose: refresh_tokens, api_tokens and device_tokens hold
// credentials, and any word that is not here keeps the key sensitive.
var tokenCounterWords = map[string]bool{
	"prompt": true, "completion": true, "total": true, "max": true, "min": true,
	"input": true, "output": true, "in": true, "out": true, "cached": true,
	"cache": true, "read": true, "write": true, "creation": true, "reasoning": true,
	"thinking": true, "thoughts": true, "candidates": true, "used": true, "usage": true,
	"count": true, "num": true, "number": true, "per": true, "second": true,
	"minute": true, "limit": true, "remaining": true, "budget": true, "context": true,
	"new": true, "generated": true, "audio": true, "text": true, "image": true,
	"accepted": true, "rejected": true, "prediction": true, "details": true,
	"estimated": true, "billed": true, "billable": true, "eval": true, "tool": true,
	"system": true, "request": true, "response": true, "to": true, "sample": true,
}

// tokenDescriptorWords are the words that, right after "token", say something
// about a token instead of naming one (token_type, tokenCount, token_status).
// token_id, token_name and token_value are left out: an id is half of some
// credentials, and the other two hold the token itself often enough.
var tokenDescriptorWords = map[string]bool{
	"type": true, "count": true, "counts": true, "limit": true, "limits": true,
	"usage": true, "status": true, "state": true, "expired": true, "valid": true,
	"ttl": true, "length": true, "budget": true, "lifetime": true, "expiry": true,
	"expires": true, "expiration": true, "details": true,
}

// isTokenDescriptorKey reports whether a key that matched the sensitive word
// "token" describes tokens instead of holding one. lk is the lowercased key.
// Two shapes qualify. The plural with nothing but counter words around it:
// prompt_tokens, max_tokens, cache_read_input_tokens, the counters every
// language-model answer carries. And the singular followed by a descriptor to
// the end of the key: token_type, totalTokenCount, token_expires_in. The value
// of such a key is not forced; it is still scored like any other value, so a
// real token under max_tokens is hidden by its own entropy.
//
// A key the user listed in PII_SENSITIVE_KEYS stays sensitive, a bare "tokens"
// stays sensitive ({"tokens": ["…"]} is a list of them), and so does any key
// with another sensitive word in it (secret_token_type, password_tokens).
func (st *configState) isTokenDescriptorKey(key, lk string) bool {
	if !strings.Contains(lk, "token") {
		return false
	}
	for _, sk := range st.config.SensitiveKeys {
		if lk == sk {
			return false
		}
	}
	var parts [maxKeyWords]string
	words := parts[:splitKeyWords(key, &parts)]
	plural, descriptor := false, false
	for i, w := range words {
		switch w {
		case "tokens":
			plural = true
		case "token":
			tail := words[i+1:]
			switch {
			case len(tail) == 1 && tokenDescriptorWords[tail[0]]:
				descriptor = true
			case len(tail) == 2 && tail[0] == "expires" && (tail[1] == "in" || tail[1] == "at"):
				descriptor = true
			case len(tail) > 0 && tail[len(tail)-1] == "tokens":
				// token … tokens: judged by the plural rule.
			default:
				return false
			}
		}
	}
	if !plural && !descriptor {
		return false
	}
	others := 0
	for _, w := range words {
		if w == "token" || w == "tokens" {
			continue
		}
		others++
		if plural && !descriptor && !tokenCounterWords[w] && !tokenDescriptorWords[w] {
			return false
		}
		if found, _ := st.keyMatcher.find(w); found {
			return false
		}
	}
	return others > 0
}

// keyNamesSecret reports whether a key names a secret outright rather than
// containing a sensitive word inside another word. It does when the whole key
// is a sensitive-key entry other than a lone weak word (password, cvv; not
// key, auth, sign, pass), when a run of two or more of its words is one
// (x-api-key contains api_key), when one of its words is a strong secret
// word (db_password, csrf-token), when it matches one of the user's
// PII_SENSITIVE_KEY_PATTERNS, or when it has a pw/pwd component (db_pwd).
// Words are split on
// '_', '-', '.', spaces and camelCase boundaries. "author", "keywords" and
// ClientAuth-Enforced (a single weak word, auth, inside a longer name) do
// not qualify.
func (st *configState) keyNamesSecret(key string) bool {
	lk := strings.ToLower(key)
	// A key the user named in PII_SENSITIVE_KEY_PATTERNS names a secret by
	// the user's own word, and so does a pw/pwd component (db_pwd, smtpPw):
	// both make a key sensitive outside the list, so neither was known here,
	// and {"first_name": "Lena"} under the pattern (^|_)name$ and {"db_pwd":
	// "Lena"} kept a value of 2 to 5 letters that {"password": "Lena"} hid.
	if st.sensitiveRegex != nil && st.sensitiveRegex.MatchString(key) {
		return true
	}
	if strings.Contains(lk, "pw") && looksLikeFieldName(key) && hasPasswordAbbrevComponent(key) {
		return true
	}
	if st.isTokenDescriptorKey(key, lk) {
		return false
	}
	var words []string
	var cur strings.Builder
	prevLower := false
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	for _, r := range key {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ':
			flush()
			prevLower = false
			continue
		case unicode.IsUpper(r) && prevLower:
			flush()
		}
		cur.WriteRune(unicode.ToLower(r))
		prevLower = unicode.IsLower(r) || unicode.IsDigit(r)
	}
	flush()

	listed := func(s string) bool {
		for _, sk := range st.config.SensitiveKeys {
			if s == sk {
				return true
			}
		}
		return false
	}
	// A lone weak word is too common as an ordinary key ({"key": "value"},
	// "auth": Auth); it counts only inside a longer run (api_key).
	weak := func(s string) bool { return s == "key" || s == "auth" || s == "sign" || s == "pass" }
	if (listed(lk) && !weak(lk)) || (len(words) == 1 && listed(words[0]) && !weak(words[0])) {
		return true
	}
	for i := range words {
		switch words[i] {
		case "password", "passwd", "passphrase", "secret", "token":
			return true
		}
		for j := i + 2; j <= len(words); j++ {
			if listed(strings.Join(words[i:j], "_")) {
				return true
			}
		}
	}
	return false
}

// isWordsSecretName reports whether a long key (lowercased) that the entropy
// guard would reject is really a secret-bearing field name: an exact entry of
// the sensitive-key list, or a name made of words with a strong secret word as
// one of its segments (aws_session_token, db_password, client_secret_value).
// The guard rejected aws_access_key_id from the default list itself: the loop
// returns on the first partial match ("key"), so the exact entry later in the
// list was never reached, and a low-entropy value after it came back in the
// clear. Weak words (key, sign, auth, pass) do not qualify: as substrings
// they sit in ordinary names (monkey, keycap_digit_one, heavy_minus_sign,
// Keyword.Namespace), and the guard is what keeps those long names from
// forcing their values; measured on the Go and Python source trees.
func (st *configState) isWordsSecretName(k string) bool {
	for _, sk := range st.config.SensitiveKeys {
		if k == sk {
			return true
		}
	}
	if !isWordsName(k) {
		return false
	}
	for _, seg := range strings.FieldsFunc(k, func(r rune) bool { return r == '_' || r == '-' }) {
		switch seg {
		case "password", "passwd", "passphrase", "secret", "token":
			return true
		}
	}
	return false
}

// isWordsName reports whether k (already lowercased) is a field name made of
// words: letters joined by at least one '_' or '-', and nothing else. A random
// token that merely contains "key" nearly always carries a digit. A dot is
// left out on purpose: dotted names are attribute paths in code
// (token.ADD_ASSIGN, Token.Name.Builtin), where "token" names a lexer token.
func isWordsName(k string) bool {
	sep := false
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c == '_' || c == '-':
			sep = true
		default:
			return false
		}
	}
	return sep && k[0] >= 'a' && k[0] <= 'z'
}

// indexWhitespace returns the index of the first space or tab in s, or -1.
// Two IndexByte calls beat strings.IndexAny on the hot path, and the common
// case (a token already split on whitespace) returns -1 after two scans.
func indexWhitespace(s string) int {
	i := strings.IndexByte(s, ' ')
	if j := strings.IndexByte(s, '\t'); j >= 0 && (i < 0 || j < i) {
		i = j
	}
	return i
}

func (st *configState) maskURLParameters(url string, sb *strings.Builder, depth int) {
	// The password in user:password@ comes first: it can hold '/', '?' or '@',
	// so it has to be cut out before anything splits the URL on those.
	if pwStart, pwEnd, ok := urlPassword(url); ok {
		sb.WriteString(url[:pwStart])
		if pw := url[pwStart:pwEnd]; isRedacted(pw) || st.isReference(pw) && !st.matchesCustomRule(pw) {
			sb.WriteString(pw)
		} else if label := matchSignature(pw); label != "" {
			st.redactWithHMAC(pw, st.entityLabel(label), "signature", sb)
		} else {
			st.redactWithHMAC(pw, st.entityLabel("key"), "key", sb)
		}
		st.maskURLParameters(url[pwEnd:], sb, depth)
		return
	}

	// No query text: nothing to mask. This guard must come first, and it is
	// load-bearing. A quoted User-Agent carries tokens like
	// `+http://www.bing.com/bingbot.htm`, which arrive here on the `://`
	// branch with no '?' at all; letting those reach the whitespace cut below
	// would hand the rest of the User-Agent to the segment scanner and redact
	// ordinary bot strings (measured: +39 077 changed lines on 300k real
	// access-log lines). Whatever that verbatim path costs in recall, it is
	// not B17's to change.
	if !strings.Contains(url, "?") {
		// The closing quote of the enclosing quoted token (and the
		// punctuation after it) is structure, not path: left on the last
		// segment, "<token>\"" failed isSecretPathSegment's character test
		// and a secret that is the last path segment of a quoted URL with no
		// query passed (a password-reset link in a JSON log, a /hooks/<token>
		// URL), while the same URL unquoted or with a query hid it.
		tail := urlClosingTail(url)
		st.writeURLPath(url[:tail], sb)
		sb.WriteString(url[tail:])
		return
	}

	// A trailing quote closes the enclosing quoted token; it is structure,
	// not URL text. Peel it off first so it neither lands inside a parameter
	// value nor reaches the segment scanner as a lone unbalanced quote. The
	// backslash of an escaped quote and the punctuation after the quote go
	// with it (see urlClosingTail).
	if tail := urlClosingTail(url); tail < len(url) {
		st.maskURLParameters(url[:tail], sb, depth)
		sb.WriteString(url[tail:])
		return
	}

	// A URL ends at the first whitespace. Inside a quoted request line
	// (`"GET /a?x=1 HTTP/1.1"`) the token runs on to the closing quote, so
	// without this cut the last parameter value swallows the space, the
	// protocol and the quote into one hash: `_=12345 HTTP/1.1"` scores as a
	// secret because it is 13+ mixed characters, while `_=12345` on its own
	// is not. Both the protocol text and the source quote count were lost
	// that way on 98.8% of real request lines carrying a query (B17). Cut at
	// the whitespace and hand the remainder to the ordinary segment scanner,
	// so the trailing text comes back verbatim and anything secret inside it
	// is still scored.
	if i := indexWhitespace(url); i >= 0 {
		st.maskURLParameters(url[:i], sb, depth)
		st.scanSegment(url[i:], sb, depth)
		return
	}

	// The guard at the top proves there is at least one '?', so parts always
	// has two or more elements here.
	parts := strings.Split(url, "?")
	st.writeURLPath(parts[0], sb)
	entropyThreshold := st.config.EntropyThreshold

	// Everything after the first '?' is query text. A well-formed URL has a
	// single '?', but malformed log lines can carry several; process each
	// '?'-separated section through the parameter loop so no bytes are dropped
	// and secrets in later sections are still scanned/redacted (B2).
	for _, section := range parts[1:] {
		sb.WriteRune('?')

		params := strings.Split(section, "&")
		for i, param := range params {
			if i > 0 {
				sb.WriteRune('&')
			}

			if strings.Contains(param, "=") {
				kv := strings.SplitN(param, "=", 2)
				key := kv[0]
				val := kv[1]

				// An empty value has nothing to hide (see processSingleToken),
				// and a marker from an earlier pass is already hidden: hashing
				// it again gave quoted URLs a new marker on every pass.
				if val == "" || isRedacted(val) || st.isSafeRegexWhitelisted(val) {
					sb.WriteString(param)
				} else if isEmailAddress(val) {
					// ?email=marcosantos@corp.example: the address is hidden
					// by its shape here as it is in processSingleToken.
					sb.WriteString(key)
					sb.WriteByte('=')
					st.redactWithHMAC(val, st.entityLabel("email"), "signature", sb)
				} else if isPhoneValue(val, isPhoneKey(key)) {
					// ?mobile=09122654130: digits alone never reach the
					// entropy threshold, so the phone is known by its shape
					// and its key, as it is outside a URL.
					sb.WriteString(key)
					sb.WriteByte('=')
					st.redactWithHMAC(val, st.entityLabel("phone"), "signature", sb)
				} else if isIDNumberValue(val) && isIDKey(key) {
					// ?national_id=141638835: known by its key, like the
					// phone above.
					sb.WriteString(key)
					sb.WriteByte('=')
					st.redactWithHMAC(val, st.entityLabel("id-number"), "signature", sb)
				} else if isSessionNumberValue(val) && isSessionKey(key) {
					// ?JSESSIONID=8092026976377529079: a session id is a
					// credential, and digits never reach the threshold.
					sb.WriteString(key)
					sb.WriteByte('=')
					st.redactWithHMAC(val, st.entityLabel("key"), "signature", sb)
				} else if isOTPValue(val) && isOTPKey(key) {
					// ?otp=928283: a one-time code is a credential for the
					// minutes it is valid, and six digits never reach the
					// threshold.
					sb.WriteString(key)
					sb.WriteByte('=')
					st.redactWithHMAC(val, st.entityLabel("key"), "signature", sb)
				} else if isDOBValue(val) && isDOBKey(key) {
					// ?dob=1986-12-01: a date is known as a date of birth by
					// its key alone, like the id number above.
					sb.WriteString(key)
					sb.WriteByte('=')
					st.redactWithHMAC(val, st.entityLabel("dob"), "signature", sb)
				} else if st.isSensitiveKey(key) {
					sb.WriteString(key)
					sb.WriteRune('=')
					st.redactWithHMAC(val, st.entityLabel("key"), "key", sb)
				} else {
					if !st.config.DisableEntropy && st.calculateComplexity(val) > entropyThreshold && !st.isTraceIDUnderKey(val, key) &&
						(!isPublicID(val) || st.matchesCustomRule(val)) {
						sb.WriteString(key)
						sb.WriteRune('=')
						st.redactWithHMAC(val, st.entityLabel("url"), "entropy", sb)
					} else if st.isSessionTokenValue(val) && isSessionKey(key) {
						// ?sid=abc123: a short session token stays under the
						// threshold, and the key says what it is.
						sb.WriteString(key)
						sb.WriteRune('=')
						st.redactWithHMAC(val, st.entityLabel("key"), "signature", sb)
					} else {
						sb.WriteString(param)
					}
				}
			} else {
				sb.WriteString(param)
			}
		}
	}
}

// urlClosingTail returns the index where the closing structure of a quoted URL
// starts, or len(url) when the URL does not end in a closing quote.
//
// The structure is the last quote after the '?', the backslash that escapes
// it, and closing punctuation after it. Before, only a bare quote at the very
// end was peeled, so the rest landed in the last parameter value and was
// hashed with it. A Go url.Error (`Get "https://host/a?key=<value>": dial tcp`)
// lost the quote and the colon. A quoted URL inside a JSON string
// (`"msg":"fetch \"https://host/a?key=<value>\" failed"`) lost the backslash
// of its closing `\"`, which ended the string early and broke the line's
// JSON. The same value also got a different marker in each of these shapes.
//
// A quote counts as escaped when an odd number of backslashes stands before
// it (`\\"` is an escaped backslash and a plain quote). A quote followed by
// anything but closing punctuation is left alone: it may be an unencoded
// quote inside the query (?q="a"&token=...), and the parameters after it
// still have to be scored.
func urlClosingTail(url string) int {
	q := strings.LastIndexByte(url, '"')
	if s := strings.LastIndexByte(url, '\''); s > q {
		q = s
	}
	if q < strings.IndexByte(url, '?') {
		return len(url)
	}
	for i := q + 1; i < len(url); i++ {
		switch url[i] {
		case ':', ',', '.', ';', ')', ']', '}', '>':
		default:
			return len(url)
		}
	}
	b := q
	for b > 0 && url[b-1] == '\\' {
		b--
	}
	if (q-b)%2 == 1 {
		return q - 1
	}
	return q
}

// urlPassword finds the password of a user:password@ userinfo right after the
// first "://" in s and returns its bounds, or ok=false when there is none.
//
// The userinfo ends at the first '@', extended past any further '@' that comes
// before the host ends at '/', '?', '#' or a space (u:p@ss@host hides p@ss). It is not stopped at
// '/', '?' or '#': generated passwords carry them unencoded often enough, and
// stopping there left the tail of the password in clear. Instead the user part,
// before the first ':', must hold none of / ? # = & — a path or a query that
// happens to contain ':' and '@' (https://medium.com/@alice,
// /login?next=a:b@c, unpkg.com/react@18) has one of them there. A "password"
// that is only digits followed by '/' is a port and a path
// (https://host:8080/users/@alice), not a password. An empty password holds
// nothing to hide.
func urlPassword(s string) (start, end int, ok bool) {
	i := strings.Index(s, "://")
	if i < 0 {
		return 0, 0, false
	}
	auth := i + 3
	rel := strings.IndexByte(s[auth:], '@')
	if rel < 0 {
		return 0, 0, false
	}
	at := auth + rel
	for {
		next := strings.IndexByte(s[at+1:], '@')
		if next < 0 || strings.ContainsAny(s[at+1:at+1+next], "/?# \t") {
			break
		}
		at += 1 + next
	}
	colon := strings.IndexByte(s[auth:at], ':')
	if colon < 0 || strings.ContainsAny(s[auth:auth+colon], "/?#=& \t") ||
		strings.ContainsAny(s[auth:at], " \t") {
		return 0, 0, false
	}
	start, end = auth+colon+1, at
	if start == end {
		return 0, 0, false
	}
	pw := s[start:end]
	if slash := strings.IndexByte(pw, '/'); slash > 0 && isDigits(pw[:slash]) {
		return 0, 0, false
	}
	return start, end, true
}

// writeURLPath writes the part of a URL before its query. The path is not
// scored by entropy: real paths are full of ids, slugs and hashes, and scoring
// them would redact most access-log lines. It is checked only for signature
// secrets, which are threshold-free and match a fixed issuer format, so a
// Telegram bot token (https://api.telegram.org/bot<id>:<token>/sendMessage)
// or a Google key in a path segment is hidden and nothing else changes.
func (st *configState) writeURLPath(path string, sb *strings.Builder) {
	if !hasPathSignature(path) && !st.hasSecretPathSegment(path) {
		sb.WriteString(path)
		return
	}
	for i, seg := range strings.Split(path, "/") {
		if i > 0 {
			sb.WriteByte('/')
		}
		keep, label := urlPathSignature(seg)
		if label == "" {
			if st.isSecretPathSegment(seg) {
				st.redactWithHMAC(seg, st.entityLabel("url"), "entropy", sb)
			} else {
				sb.WriteString(seg)
			}
			continue
		}
		sb.WriteString(seg[:keep])
		st.redactWithHMAC(seg[keep:], st.entityLabel(label), "signature", sb)
	}
}

// hasSecretPathSegment reports whether any '/'-separated segment of a URL
// path is a random-looking token (see isSecretPathSegment).
func (st *configState) hasSecretPathSegment(path string) bool {
	if len(path) < minSignatureLength {
		return false
	}
	for seg := range strings.SplitSeq(path, "/") {
		if st.isSecretPathSegment(seg) {
			return true
		}
	}
	return false
}

// isSecretPathSegment reports whether one URL path segment is a token used
// as a credential in the path: an API key in
// /mathutrice/4283fefc63f0cd0e873a0000c6d07ef7/v1/chat/completions, or a
// base64url secret. Before, a URL path was written as it is unless a
// segment matched an issuer signature, so any other secret in a path passed.
// Only a plain token of 20 to 128 characters from [A-Za-z0-9_-] counts, with
// a letter and a digit and a score above the threshold; a public identifier
// of a known length (a 40-hex commit, a 24-hex object id, a dashed UUID) is
// written as before, and so is a URL-encoded or dotted segment (a slug, a
// file name with a content hash), which is a name and not a secret.
func (st *configState) isSecretPathSegment(seg string) bool {
	if st.config.DisableEntropy || len(seg) < 20 || len(seg) > 128 {
		return false
	}
	letters, digits := false, false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case c >= '0' && c <= '9':
			digits = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			letters = true
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	if !letters || !digits {
		return false
	}
	if isGitHash(seg) || isGitHashRange(seg) || isMongoObjectID(seg) || isUUID(seg) || isPublicID(seg) {
		return false
	}
	// A content digest in a path (/blobs/sha256/<64 hex>, a SHA-512 of 128)
	// is public. A 32-hex segment is kept in scope on purpose: an MD5 or a
	// trace id has the same shape as the gateway key this rule is for, and
	// the two cannot be told apart by shape.
	if (len(seg) == 64 || len(seg) == 128) && isHexString(seg) {
		return false
	}
	if isSnakeCaseWords(seg) {
		return false
	}
	return st.calculateComplexity(seg) > st.config.EntropyThreshold
}

// isHexString reports whether s is non-empty and all hexadecimal digits.
func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// -----------------------------------------------------------------------------
// Safety Whitelists
// -----------------------------------------------------------------------------

// isSafeRegexWhitelisted reports whether content matches a user-configured
// PII_SAFE_REGEX_LIST rule. processSingleToken already checks cfg.SafeRegexes
// on the normal token pipeline; this lets the redaction paths that bypass
// that pipeline (Luhn card sequences in scanLine, URL query parameters in
// maskURLParameters) honor the same explicit whitelist instead of silently
// ignoring it (B10).
func (st *configState) isSafeRegexWhitelisted(content string) bool {
	if len(content) < 3 {
		return false
	}
	for _, rule := range st.config.SafeRegexes {
		if rule.Regexp.MatchString(content) {
			return true
		}
	}
	return false
}

func isSafe(token string) bool { return isSafeClass(token, classOf(token)) }

func isSafeClass(token string, class tokenClass) bool {
	// Note: URL check moved up to processTokenLogic to handle masking.

	if !class.has(hasShape) {
		return isTimestamp(token) || isGitHash(token) || isMongoObjectID(token) || isSSHKey(token)
	}

	// URL / Protocol (Fallback only)
	if strings.Contains(token, "://") {
		return true
	}

	// Usage of Helper Functions to reduce complexity
	// Note: isUUID is checked via Hybrid Validation, so it's not here
	if class.has(hasColon) && isIPv6(token) || isTimestamp(token) || isImage(token) {
		return true
	}

	if isPath(token) || isFileName(token) || isGitHash(token) || isGitHashRange(token) || isMongoObjectID(token) {
		return true
	}

	if isSSHKey(token) || isGeneratedUsername(token) || isPlainDecimal(token) {
		return true
	}

	// An issuer prefix (sk_live_, ghp_, xoxb-) wins over the word shape.
	if isSnakeCaseWords(token) && matchSignature(token) == "" {
		return true
	}

	return false
}

// isSnakeCaseWords reports whether token is two or more lowercase ASCII words
// joined by underscores: token_value, not_found, read_write, request_id. Such
// identifiers sit right at the entropy threshold (the underscore adds a
// character class) and were hidden in value position and in prose. A random
// secret is not made of lowercase words only; one that carries a digit or an
// uppercase letter (hqw55CTBeUqNyfgG89hH_mA) does not match.
func isSnakeCaseWords(token string) bool {
	if len(token) < 3 || token[0] == '_' || token[len(token)-1] == '_' || !strings.Contains(token, "_") {
		return false
	}
	prevUnderscore := false
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c >= 'a' && c <= 'z':
			prevUnderscore = false
		case c == '_':
			if prevUnderscore {
				return false
			}
			prevUnderscore = true
		default:
			return false
		}
	}
	return true
}

func isPlainDecimal(token string) bool {
	// Plain decimal number: optional sign, digits, one dot, digits, optional
	// exponent (6742381.25, -0.5, 6.39426e-05). The dot adds a second
	// character class, so a full-precision float can cross the entropy
	// threshold on the class bonus alone; a token of this shape is a
	// measurement, not a secret. Exponent-only forms without a dot (1e10)
	// deliberately do not match.
	s := token
	if len(s) > 1 && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i >= len(s) || s[i] != '.' {
		return false
	}
	i++
	fracStart := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == fracStart {
		return false
	}
	if i == len(s) {
		return true
	}
	if s[i] != 'e' && s[i] != 'E' {
		return false
	}
	i++
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	expStart := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i > expStart && i == len(s)
}

func isHexStr(s string) bool {
	for _, r := range s {
		if !isHex(r) {
			return false
		}
	}
	return true
}

func isTimestamp(token string) bool {
	// Unix Timestamp (10 digits, starts with 17.., 18.., 2...)
	// 1700000000 is year 2023. ~2033 is 2000000000.
	// Check if pure digits and length 10.
	if len(token) == 10 && isDigits(token) {
		// Unix Timestamp (10 digits).
		// Current time (2023-2026) starts with 17 or 18.
		// Future proofing: also accept 19, 20 (up to year 2033+)
		if strings.HasPrefix(token, "17") || strings.HasPrefix(token, "18") ||
			strings.HasPrefix(token, "19") || strings.HasPrefix(token, "20") {
			return true
		}
	}

	// ISO8601 / RFC3339
	// 2026-01-30...
	// Req: Start with 4 digits, then -, then 2 digits.
	if len(token) >= 10 {
		if isDigits(token[0:4]) && token[4] == '-' && isDigits(token[5:7]) && token[7] == '-' {
			return true
		}
	}
	return false
}

// isISO8601Timestamp reports whether s is exactly one RFC 3339 / ISO 8601
// date-time: YYYY-MM-DDTHH:MM:SS, then an optional fraction ('.' or ',' and
// one to nine digits), then an optional zone (Z, +HH:MM, +HHMM or +HH, with
// either sign). Nothing may follow, so a token that merely starts with a
// timestamp is not one.
func isISO8601Timestamp(s string) bool {
	if len(s) < 19 {
		return false
	}
	if !isDigits(s[0:4]) || s[4] != '-' || !isDigits(s[5:7]) || s[7] != '-' || !isDigits(s[8:10]) {
		return false
	}
	if s[10] != 'T' && s[10] != 't' {
		return false
	}
	if !isDigits(s[11:13]) || s[13] != ':' || !isDigits(s[14:16]) || s[16] != ':' || !isDigits(s[17:19]) {
		return false
	}
	i := 19
	if i < len(s) && (s[i] == '.' || s[i] == ',') {
		j := i + 1
		for j < len(s) && j-(i+1) < 9 && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j == i+1 {
			return false
		}
		i = j
	}
	if i == len(s) {
		return true
	}
	switch s[i] {
	case 'Z', 'z':
		return i+1 == len(s)
	case '+', '-':
		zone := s[i+1:]
		switch len(zone) {
		case 2, 4:
			return isDigits(zone)
		case 5:
			return isDigits(zone[0:2]) && zone[2] == ':' && isDigits(zone[3:5])
		}
	}
	return false
}

func isImage(token string) bool {
	// common docker registries or image formats
	// e.g. docker.io/..., library/..., gcr.io/...
	if !strings.Contains(token, ".io") {
		return false
	}
	if strings.Contains(token, "docker.io") || strings.Contains(token, "gcr.io") || strings.Contains(token, "quay.io") {
		return true
	}
	// common image extensions? not usually in logs unless URL.
	// common structure "name:tag" where name is alpha.
	return false
}

func isIPv6(token string) bool {
	if strings.Count(token, ":") >= 2 {
		isIPv6 := true
		for _, r := range token {
			if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') && r != ':' {
				isIPv6 = false
				break
			}
		}
		if isIPv6 {
			return true
		}
	}
	return false
}

// isFileName reports whether token has the shape of a file name or relative
// path with an extension: report.csv, src/main.go, app/models/user.py,
// invoice_2024.xlsx. isPath covers absolute and Windows paths only, so these
// were scored on entropy, where "." "/" "_" add class bonus on top of the
// letters and digits and push most real names over the threshold (#189).
//
// The shape is deliberately narrow so that no known secret format fits it:
// only [A-Za-z0-9._/-] (no "=", "+", ":", "@"), a non-empty stem, and a last
// "."-separated extension of 1 to 5 alphanumerics starting with a letter.
// JWTs and SendGrid-style keys have long base64 segments after their last
// dot, IPv4 addresses and version strings end in digits, e-mails carry "@",
// URLs are handled before this rule. Extensionless names (Dockerfile,
// Makefile) and dot-files with an empty stem (.gitignore) do not match.
// randomPartMinLength is the shortest part of a file-name-shaped token that
// isFileName reads as a random run when it mixes capitals, small letters and
// digits.
const randomPartMinLength = 32

func isFileName(token string) bool {
	if len(token) < 3 || len(token) > 256 || token[0] == '.' && token[1] == '/' {
		return false // "./x" and "../x" are isPath's job
	}
	if strings.IndexByte(token, '.') < 0 {
		return false // no extension possible; cheap exit for the common token
	}
	lastDot, lastSlash := -1, -1
	partStart, upper, lower, digit := 0, false, false, false
	for i := 0; i <= len(token); i++ {
		if i == len(token) || token[i] == '.' || token[i] == '/' {
			// A long part that mixes capitals, small letters and digits is a
			// random run, not a name: a Gigya login token
			// (st2.s.<34>.<80>.<50>.sc3) ends in a short part that reads as
			// an extension and was passed whole. A content hash in a built
			// file name (main.3f9a8b7c6d5e.js) is one case and short, and a
			// long camelCase name is still scored word by word after this.
			if i-partStart >= randomPartMinLength && upper && lower && digit {
				return false
			}
			partStart, upper, lower, digit = i+1, false, false, false
		}
		if i == len(token) {
			break
		}
		c := token[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		case c == '_', c == '-':
		case c == '.':
			if i > 0 && token[i-1] == '.' {
				return false // "file..txt", "../x"
			}
			lastDot = i
		case c == '/':
			if i == 0 || token[i-1] == '/' {
				return false // absolute paths are isPath's job; "//" is not a path
			}
			lastSlash = i
		default:
			return false
		}
	}
	if lastDot <= lastSlash+1 {
		return false // no extension in the last segment, or a dot-file with an empty stem
	}
	ext := token[lastDot+1:]
	if len(ext) == 0 || len(ext) > 5 || !isASCIILetter(ext[0]) {
		return false
	}
	for i := 1; i < len(ext); i++ {
		if !isASCIILetter(ext[i]) && !isASCIIDigit(ext[i]) {
			return false
		}
	}
	return true
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isASCIIDigit(c byte) bool  { return c >= '0' && c <= '9' }

func isPath(token string) bool {
	// Unix Paths. One segment after the slash (/tmp, /python3, /app.log) is
	// a path only when it reads as a name: a base64 value starts with '/'
	// about once in 64 (sgcookie: /BQtKx2y0rd...), and as a "path" it was
	// never scored.
	if strings.HasPrefix(token, "/") {
		return strings.IndexByte(token[1:], '/') >= 0 || looksLikeFieldName(token[1:])
	}
	if strings.HasPrefix(token, "./") || strings.HasPrefix(token, "../") {
		return true
	}

	// Windows Paths / Namespaces
	// 1. Drive letter (e.g. C:\...)
	if len(token) >= 3 && unicode.IsLetter(rune(token[0])) && token[1] == ':' && token[2] == '\\' {
		return true
	}

	// 2. UNC Path (e.g. \\Server\Share)
	if strings.HasPrefix(token, `\\`) {
		return true
	}

	// 3. Generic Windows Path or Namespace (contains at least two backslashes)
	// e.g. "app\modules\adaptivephishing" or "System\Windows\.."
	// We require at least 2 backslashes to avoid false positives with escaped chars in other contexts,
	// though the tokenizer handles those.
	if strings.Count(token, `\`) >= 2 {
		return true
	}

	return false
}

func isGitHash(token string) bool {
	return len(token) == 40 && isHexStr(token)
}

// isGitHashRange reports whether token is a git object range such as
// 3b18e51..a1c9f02 (the `index` line of a diff, `git log A..B`): two
// hex runs of 7 to 40 characters joined by ".." or "...".
func isGitHashRange(token string) bool {
	i := strings.Index(token, "..")
	if i < 7 {
		return false
	}
	rest := strings.TrimPrefix(token[i+2:], ".")
	return isAbbrevHash(token[:i]) && isAbbrevHash(rest)
}

func isAbbrevHash(s string) bool {
	return len(s) >= 7 && len(s) <= 40 && isHexStr(s)
}

// gitDiffHeaderPrefixes are the line starts of the `git diff` header
// grammar that carry paths or hashes: the file pair, the old/new markers
// (prefixed or /dev/null), renames and copies, and the binary-file notice.
// Body lines ("+", "-", " ") are deliberately absent — they are scanned.
var gitDiffHeaderPrefixes = [...]string{
	"diff --git ",
	"diff --cc ",
	"diff --combined ",
	"--- a/",
	"+++ b/",
	"--- \"a/",
	"+++ \"b/",
	"--- /dev/null",
	"+++ /dev/null",
	"rename from ",
	"rename to ",
	"copy from ",
	"copy to ",
	"Binary files ",
}

// isGitDiffHeader reports whether line is a git diff header line (see
// gitDiffHeaderPrefixes). The `index <hash>..<hash> <mode>` line is not
// listed: its range token is covered by isGitHashRange and the rest is
// low-entropy.
func isGitDiffHeader(line string) bool {
	for _, p := range gitDiffHeaderPrefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

func isMongoObjectID(token string) bool {
	return len(token) == 24 && isHexStr(token)
}

func isSSHKey(token string) bool {
	// SSH Public Key (starts with ssh-rsa, ssh-ed25519)
	if strings.HasPrefix(token, "ssh-") {
		return true
	}

	return isSSHKeyBody(token)
}

// sshKeyTypes are the algorithm names an SSH public key carries inside its own
// body. A real body is an SSH wire-format string list: a 4-byte big-endian
// length followed by that many bytes of algorithm name, and the name always
// repeats what stands in front of the blob ("ssh-rsa AAAAB3NzaC1yc2E...").
var sshKeyTypes = map[string]bool{
	"ssh-rsa":                            true,
	"ssh-dss":                            true,
	"ssh-ed25519":                        true,
	"ssh-ed448":                          true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// isSSHKeyBody reports whether the token is the base64 body of an SSH public
// key. The check used to be "starts with AAAA, looks like base64, longer than
// 20" — a free pass for any blob whose first three bytes happen to be zero,
// which is a recall hole rather than a whitelist (F2). Decoding the first field
// and requiring a known algorithm name keeps real public keys readable and
// gives everything else back to the scorer.
func isSSHKeyBody(token string) bool {
	if !strings.HasPrefix(token, "AAAA") || len(token) <= 20 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '+' || c == '/' || c == '=' {
			continue
		}
		return false
	}

	// The algorithm name sits in the first bytes, so only the head is decoded.
	head := token
	if len(head) > 64 {
		head = head[:64]
	}
	head = head[:len(head)/4*4]
	raw, err := base64.StdEncoding.DecodeString(head)
	if err != nil || len(raw) < 8 {
		return false
	}
	n := int(binary.BigEndian.Uint32(raw[:4]))
	if n < 7 || n > 40 || 4+n > len(raw) {
		return false
	}
	return sshKeyTypes[string(raw[4:4+n])]
}

func isGeneratedUsername(token string) bool {
	if strings.HasPrefix(token, "user_") {
		// Safe if rest is just hex/digits/alpha and reasonable length
		rest := token[5:]
		if len(rest) > 0 && len(rest) < 12 {
			isSafeUser := true
			for _, r := range rest {
				if !isHex(r) && r != '_' { // Hex + maybe underscore?
					isSafeUser = false
					break
				}
			}
			if isSafeUser {
				return true
			}
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Luhn Check (Preserved)
// -----------------------------------------------------------------------------

type Range struct {
	Start, End int
}

func FindLuhnSequences(line string) []Range {
	var ranges []Range
	for from := 0; ; {
		first, last, ok := nextCardRun(line, from)
		if !ok {
			return mergeRanges(ranges)
		}
		for start := first; start <= last; start++ {
			// The first digit of every issuer prefix (see bin.go) is 2 to 6, and
			// after a letter or a digit no length passes isValidBoundary.
			if line[start] < '2' || line[start] > '6' ||
				start > 0 && (isASCIIDigit(line[start-1]) || isASCIILetter(line[start-1])) {
				continue
			}
			// ASCII digits only: the checks below do byte math (line[idx]-'0'),
			// and a digit of another script would feed them the bytes of a
			// multibyte character.
			var window [maxCardDigits]int
			window[0] = start
			n := 1
			for next := nextConnectedDigit(line, start); next > 0 && n < maxCardDigits; next = nextConnectedDigit(line, next) {
				window[n] = next
				n++
			}
			for l := minCardDigits; l <= n; l++ {
				if isCardNumber(line, window[:l]) {
					ranges = append(ranges, Range{Start: start, End: window[l-1] + 1})
				}
			}
		}
		from = last + 1
	}
}

// isCardNumber reports whether the digits at indices are a card number. The
// cheap checks come first, and each one rejects most candidates.
func isCardNumber(line string, indices []int) bool {
	// A checksum alone accepts one random digit string in ten; require an
	// issuer prefix and a length that issuer uses (F7, see bin.go).
	return matchesCardBIN(line, indices) &&
		isValidBoundary(line, indices[0], indices[len(indices)-1]+1) &&
		// Guard against degenerate all-same-digit padding (e.g.
		// "0000000000000000", which is Luhn-valid by construction). Real card
		// numbers, including common test cards like Visa's 4111111111111111,
		// can have as few as 2 distinct digits, so the threshold must stay at
		// 2, not higher.
		countDistinctDigits(line, indices) >= 2 &&
		validLuhnFromIndices(line, indices)
}

func countDistinctDigits(line string, indices []int) int {
	seen := 0
	mask := 0
	for _, idx := range indices {
		d := int(line[idx] - '0')
		// Safety bound check
		if d >= 0 && d <= 9 {
			if (mask & (1 << d)) == 0 {
				mask |= (1 << d)
				seen++
			}
		}
	}
	return seen
}

func validLuhnFromIndices(line string, indices []int) bool {
	n := len(indices)
	sum := 0
	alternate := false
	for i := n - 1; i >= 0; i-- {
		r := line[indices[i]]
		digit := int(r - '0')
		if alternate {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		sum += digit
		alternate = !alternate
	}
	return sum%10 == 0
}

func mergeRanges(ranges []Range) []Range {
	if len(ranges) == 0 {
		return ranges
	}
	var merged []Range
	current := ranges[0]
	for i := 1; i < len(ranges); i++ {
		next := ranges[i]
		if next.Start <= current.End {
			if next.End > current.End {
				current.End = next.End
			}
		} else {
			merged = append(merged, current)
			current = next
		}
	}
	merged = append(merged, current)
	return merged
}

func areDigitsConnected(line string, indices []int) bool {
	for k := 1; k < len(indices); k++ {
		if !digitsConnected(line, indices[k-1], indices[k]) {
			return false
		}
	}
	return true
}

// digitsConnected reports whether the digits at prevIdx and currIdx are
// adjacent or one space or dash apart, the step of areDigitsConnected.
func digitsConnected(line string, prevIdx, currIdx int) bool {
	diff := currIdx - prevIdx
	if diff > 2 {
		return false
	}
	if diff == 2 {
		sep := line[prevIdx+1]
		if sep != ' ' && sep != '-' {
			return false
		}
	}
	return true
}

// prevRune decodes the rune ending at byte offset idx (exclusive), with an
// ASCII fast path. A single byte cast (rune(line[idx-1])) misreads multibyte
// UTF-8 neighbors: the continuation byte of a Cyrillic letter looks like a
// non-letter Latin-1 rune and lets a letter-adjacent card run pass.
func prevRune(line string, idx int) rune {
	if b := line[idx-1]; b < utf8.RuneSelf {
		return rune(b)
	}
	r, _ := utf8.DecodeLastRuneInString(line[:idx])
	return r
}

// nextRune decodes the rune starting at byte offset idx, ASCII fast path.
func nextRune(line string, idx int) rune {
	if b := line[idx]; b < utf8.RuneSelf {
		return rune(b)
	}
	r, _ := utf8.DecodeRuneInString(line[idx:])
	return r
}

func isValidBoundary(line string, startIdx, endIdx int) bool {
	// BOUNDARY CHECK: Ensure we are not inside a word or larger number
	if startIdx > 0 {
		r := prevRune(line, startIdx)
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
		// UUID/Alphanumeric check: if separator is '-', check prev char
		if r == '-' || r == '.' {
			if startIdx > 1 {
				r2 := prevRune(line, startIdx-1)
				if unicode.IsLetter(r2) {
					return false
				}
				// Decimal check: digits on both sides of a '.' mean the run
				// is the fractional part of a number (0.6378436834372556),
				// not a standalone card candidate.
				if r == '.' && unicode.IsDigit(r2) {
					return false
				}
			}
		}
	}
	if endIdx < len(line) {
		r := nextRune(line, endIdx)
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
		// UUID/Alphanumeric check: if separator is '-', check next char
		if r == '-' || r == '.' {
			if endIdx+1 < len(line) {
				r2 := nextRune(line, endIdx+1)
				if unicode.IsLetter(r2) {
					return false
				}
				// Decimal check: run followed by '.<digit>' is the integer
				// part of a number (6378436834372556.25), not a card.
				if r == '.' && unicode.IsDigit(r2) {
					return false
				}
			}
		}
	}
	return true
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

func isDigits(s string) bool {
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func isHex(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

type segmentState struct {
	pendingKeySensitive     bool
	pendingContextSensitive bool // NEW: For "Error: secret"
	isInValuePos            bool // Tracks if we are physically after a ':' or '=' separator
	valueOfQuotedKey        bool // The key before the separator was quoted (JSON), so a hidden bare value is quoted too
	lastTokenQuoted         bool // The previous token started with a quote

	// Generic KV Support
	pendingGenericKey    bool // True if last key was "key", "name"
	nextValueIsSensitive bool // True if "key"="password", so next "value" is sensitive

	pendingBearer bool // True if the previous token was the "Bearer" auth scheme
	// True if that Bearer stood in the value slot of a sensitive key
	// ("Authorization: Bearer", "authorization=Bearer"): the next token is
	// the credential, whatever its length (see processAndAppend).
	bearerAfterKey bool
	pendingBasic   bool // True if the previous token was the "Basic" auth scheme right after an auth key
	pendingScheme  bool // True if the previous token was an auth scheme word (QBox, AWS, Hawk) in the forced slot after a sensitive key
	// True if the previous token was a lone "=" or ":" right after a
	// sensitive key: the auth scheme may still follow ("Authorization = Basic").
	sepAfterSensitiveKey bool
	prevClean            string // the previous token without quotes and a trailing separator

	pendingHashKey bool // True if the previous token was a commit/sha key ("commit": or git_sha=)
	// The key of the previous token when that token ended with a separator
	// ("trace_id":, traceId=) or was a lone one after the key (trace_id =).
	pendingPairKey string
	// True if the previous token was a session or cookie key with its
	// separator ("sid:", "Set-Cookie:", "session_id":): the next token is
	// hidden when it has the shape of a session token (isSessionTokenValue).
	pendingSessionKey bool

	// True after "<sensitive word> is": the next token is forced only if it
	// has the shape of a secret (see processAndAppend).
	pendingAfterCopula bool
	// True if the previous token was a strong secret word (password, token).
	prevStrongSecretWord bool

	// The segment being scanned and where the current token starts in it (see
	// isFallbackValue).
	segment string
	at      int

	// True right after an existing [HIDDEN…] marker (see scanSegment).
	afterMarker bool

	// True when a '(' or '[' opened right after a context word and no token
	// has followed yet: "WARNING (SyncWorker_3) [pkg.module] ...", "ERROR
	// [http-nio-8080-exec-1] ...". What sits in the brackets there is a field
	// of the log prefix (thread, logger), not the thing the error is about.
	bracketAfterContext bool

	// True if the previous token was a key that a word in front makes more than
	// a field (license key:, see isTwoWordKey).
	twoWordKey bool

	// True if the pending key names a secret outright (see keyNamesSecret).
	keyNamesSecret bool
}

// valueWritten drops what the tokens before a value have said about it: the
// value has been written without processAndAppend.
func (state *segmentState) valueWritten() {
	state.pendingKeySensitive = false
	state.pendingContextSensitive = false
	state.pendingBearer = false
	state.pendingBasic = false
	state.pendingScheme = false
	state.isInValuePos = false
}

// looksLikeSecretWord reports whether a word carries a digit, or a symbol
// other than the hyphen and dot that ordinary words contain.
func looksLikeSecretWord(s string) bool {
	for _, r := range s {
		if unicode.IsDigit(r) || (!unicode.IsLetter(r) && r != '-' && r != '.' && r != '_' && r != '\'') {
			return true
		}
	}
	return false
}

// isAuthSchemeWord reports whether s has the shape of an HTTP auth scheme
// name as a client writes it in front of a credential: a capital letter, then
// 2 to 23 ASCII letters, digits or dashes (Basic, Bearer, QBox, Qiniu, AWS,
// AWS4-HMAC-SHA256, Hawk, SSWS, Negotiate). The caller checks that it stands
// in the value slot of a sensitive key; the shape alone is any capitalised
// word.
func isAuthSchemeWord(s string) bool {
	if len(s) < 3 || len(s) > 24 || s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '-' {
			return false
		}
	}
	return true
}

// isSchemeParameter reports whether s is a name=value parameter of an auth
// scheme rather than its credential: an '=' with no ':' in front of it
// (realm="restricted", Credential=AKIA.../20130524/..., id="dh37fgj492je").
// A credential of the <key>:<signature>= shape has its ':' first.
func isSchemeParameter(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq < 0 {
		return false
	}
	colon := strings.IndexByte(s, ':')
	return colon < 0 || eq < colon
}

// strongSecretWords are the sensitive words that, in prose, name a secret
// rather than something ordinary ("the key is base32").
var strongSecretWords = map[string]bool{"pass": true, "password": true, "passwd": true, "passphrase": true, "secret": true, "token": true}

// copulaWords link a sensitive word to its value in prose: "password is x".
var copulaWords = map[string]bool{"is": true, "was": true, "are": true, "were": true}

// longAuthSchemes are the auth scheme names too long for the short-word rule
// to free in the value slot of an authorization key (see processAndAppend).
var longAuthSchemes = map[string]bool{"bearer": true, "digest": true, "negotiate": true}

// isHashKeyName reports whether a key names a commit or content hash: sha,
// git_sha, commit, commit_id, hash, rev, revision.
func isHashKeyName(k string) bool {
	lk := strings.ToLower(trimQuotes(k))
	if strings.Contains(lk, "commit") {
		return true
	}
	if i := strings.LastIndexAny(lk, "_-."); i != -1 {
		lk = lk[i+1:]
	}
	switch lk {
	case "sha", "sha1", "hash", "rev", "revision":
		return true
	}
	return false
}

func isShortHex(s string) bool {
	return len(s) >= 7 && len(s) <= 40 && isHexStr(s)
}

// isShortHashUnderHashKey reports whether tok is an abbreviated hash in a
// commit/sha context: the value token right after such a key, or a one-token
// pair (git_sha=a1b2c3d, "commit":"a1b2c3d"). A sensitive key never counts,
// so password_hash=… is still hidden.
func (st *configState) isShortHashUnderHashKey(tok string, afterHashKey bool) bool {
	if afterHashKey {
		return isShortHex(trimQuotes(strings.TrimSuffix(tok, ",")))
	}
	k, v, ok := splitCompactPair(tok)
	if !ok {
		k, v, ok = strings.Cut(tok, "=")
		k, v = trimQuotes(k), trimQuotes(v)
	}
	return ok && isShortHex(v) && isHashKeyName(k) && !st.isSensitiveKey(k)
}

// genericValueKeys are the keys that carry the value of a generic pair such as
// {"name": "DB_PASSWORD", "value": "…"} (Kubernetes env) or
// {"setting": "token", "data": "…"}.
var genericValueKeys = map[string]bool{"value": true, "val": true, "values": true, "data": true}

// isGenericValueKey reports whether k carries the value of a generic pair: one
// of genericValueKeys, or a name whose last word is "value" (attributeValue in
// an OCPP 2.0.1 SetVariables frame, attribute_value, newValue).
func isGenericValueKey(k string) bool {
	lk := strings.ToLower(k)
	if genericValueKeys[lk] {
		return true
	}
	i := len(k) - len("value")
	if i <= 0 || lk[i:] != "value" {
		return false
	}
	return k[i] == 'V' || k[i-1] == '_' || k[i-1] == '-' || k[i-1] == '.'
}

// pairKey returns the key of a token that opens or holds a key/value pair:
// "k": or k= (value in the next token), "k":"v" or k=v (both in this one).
func pairKey(tok string) (string, bool) {
	if k, _, ok := splitCompactPair(tok); ok {
		return k, true
	}
	if i := strings.IndexAny(tok, ":="); i > 0 {
		k := trimQuotes(tok[:i])
		if k != "" && !strings.ContainsAny(k, " \"'") {
			return k, true
		}
	}
	return "", false
}

// splitCompactPair splits a quoted JSON pair with no space after the colon,
// "k":"v", into its unquoted key and value.
func splitCompactPair(tok string) (key, val string, ok bool) {
	// Double quotes are JSON; single quotes are a Python dict repr
	// ({'authorization':'Basic ...'}), which logs the same pairs.
	if len(tok) < 5 || (tok[0] != '"' && tok[0] != '\'') {
		return "", "", false
	}
	q := tok[0]
	end := strings.IndexByte(tok[1:], q) + 1
	if end == 0 || end+1 >= len(tok) || tok[end+1] != ':' {
		return "", "", false
	}
	v := tok[end+2:]
	if len(v) < 2 || (v[0] != '"' && v[0] != '\'') || v[len(v)-1] != v[0] {
		return "", "", false
	}
	return tok[1:end], v[1 : len(v)-1], true
}

func (st *configState) processAndAppend(token string, sb *strings.Builder, state *segmentState, depth int) {
	if st.passPlainToken(token, sb, state, depth) {
		return
	}

	// What the token is made of decides which of the checks below can say yes.
	// trimmed and cleanToken are parts of it, so what it lacks they lack too.
	class := classOf(token)
	pairLike := class.has(hasEqual | hasQuote)

	// 0. Pre-analysis for Generic Key State (before token is consumed/redacted)
	trimmed := strings.TrimSpace(token)
	cleanToken := trimmed
	// Strip trailing separators for analysis
	if strings.HasSuffix(cleanToken, ":") || strings.HasSuffix(cleanToken, "=") {
		cleanToken = cleanToken[:len(cleanToken)-1]
	}
	cleanToken = trimQuotes(cleanToken)
	// The case-insensitive checks below used to read a strings.ToLower copy
	// of every token, one allocation per token with an upper-case letter
	// and 5-8% of scan time; lower keeps the lowered form on the stack for
	// an ASCII token (see loweredToken).
	lower := newLoweredToken(cleanToken)

	// "Authorization=Basic <base64>" in one token (a Java Map printed with
	// toString, logfmt): the pair's value is the scheme, and the forced
	// value was the word Basic while the credential after it passed. Keep
	// the scheme word and force the credential, as after "Authorization:
	// Basic".
	// The last letter is checked first, as this runs on every token.
	if n := len(trimmed); class.has(hasEqual) && n > 0 && (trimmed[n-1]|0x20 == 'c' || trimmed[n-1]|0x20 == 'r') {
		if k, v, ok := strings.Cut(trimmed, "="); ok && k != "" &&
			(strings.EqualFold(v, "basic") || strings.EqualFold(v, "bearer")) && st.isSensitiveKey(trimQuotes(k)) {
			sb.WriteString(token)
			state.pendingKeySensitive = false
			state.pendingContextSensitive = false
			state.pendingAfterCopula = false
			state.prevStrongSecretWord = false
			state.pendingHashKey = false
			state.pendingPairKey = ""
			state.bracketAfterContext = false
			state.afterMarker = false
			state.isInValuePos = false
			state.pendingBearer = strings.EqualFold(v, "bearer")
			state.bearerAfterKey = state.pendingBearer
			state.pendingBasic = strings.EqualFold(v, "basic")
			state.pendingScheme = false
			state.sepAfterSensitiveKey = false
			state.prevClean = ""
			return
		}
	}

	// Check if this token is a "Generic Key" identifier (e.g. "key", "name")
	isGenericKeyName := lower.is("key") || lower.is("name") || lower.is("setting")

	// 1. Process Token
	//
	// "Authorization: Bearer <token>" has no key=value pair around the credential
	// itself: the sensitive key spends its one forced slot on the word "Bearer"
	// and the token after it goes free. Force that token too — but only when it
	// is long enough to be a credential, so prose like "the bearer of this note"
	// keeps its next word (the B1 lesson: a bare keyword must not redact
	// ordinary text after it).
	forced := state.pendingKeySensitive
	// Whether this token sits in the forced slot after a key, before the
	// rules below give the slot up: an auth scheme word is recognised there.
	afterSensitiveKey := forced
	// "Authorization = Basic <base64>": the separator standing alone spent
	// the key's forced slot, so the scheme word after it was not recognised
	// and the credential was left to its score (8 of 150 random Basic values
	// passed whole, and the padding of most others was cut off the marker).
	// The scheme slot survives the separator; the force on an ordinary value
	// does not ("password = password" in code stays, see the copula rule).
	// The key may also arrive in value position, where it is not reported as
	// a key ("Header: Authorization = Basic ..."): the lone separator after a
	// sensitive word opens the slot the same way.
	schemeSlot := afterSensitiveKey || state.sepAfterSensitiveKey
	prevClean := state.prevClean
	state.sepAfterSensitiveKey = (trimmed == "=" || trimmed == ":") &&
		(forced || (prevClean != "" && st.isSensitiveKey(prevClean)))
	state.prevClean = cleanToken
	// A bare sensitive word in prose ("password was rejected", "pass an
	// extraordinary resolution", "token to the") forces its next token, and the
	// forced path skips MinSecretLength — so two-letter words got redacted
	// (B12). Keep the force for anything that can be a secret: long enough, or
	// carrying a digit or symbol ("password: 12345"). A short all-letter word
	// cannot be one, so it keeps its text. key=value pairs never come through
	// here (processEqualPair) and stay fully forced.
	//
	// Not after a key that names a secret outright, in value position:
	// {"password": "ab"} and x-api-key: abc came back unchanged, while the
	// compact {"password":"ab"} was hidden. The relaxation stays for keys where
	// a sensitive word only sits inside another word ("author": None,
	// "keywords": None, "ClientAuth-Enforced": "PASS"), which is what it
	// protects on real code and logs.
	// A literal (true, null, None) is never a secret, whatever the key.
	if forced && len(cleanToken) < st.config.MinSecretLength && isAllLetters(cleanToken) &&
		(!state.isInValuePos || !state.keyNamesSecret || lower.in(valueLiterals)) {
		forced = false
	}
	// In prose, the same for a one- or two-character token of any kind: the
	// 0 in self.auth[0] or "the password 0 is" is an index or a count, not a
	// secret. Three characters stay forced, so "cvv 123" is still hidden, and
	// the value after "password:" keeps its force whatever its length.
	if forced && !state.isInValuePos && utf8.RuneCountInString(cleanToken) < 3 {
		forced = false
	}
	// A bare sensitive word in prose is followed by an ordinary word far more
	// often than by a secret: "token expired", "authentication failed", "key
	// rotation done", "authorization invalid - UN:lena". Free an all-letter
	// token that reads as English by the bigram table. A word with a digit
	// or a symbol keeps the force ("password hunter2"), and so does any value
	// after a separator ("password: swordfish", "password=swordfish"), which
	// is not prose. The cost is a dictionary-word password written bare
	// after the word "password", which KNOWN_LIMITATIONS already gives up.
	if forced && !state.isInValuePos && isAllLetters(cleanToken) && (st.calculateBigramAdjustment(lower.forBigrams()) < 0 || !hasASCII(cleanToken)) {
		// A word with no ASCII in it at all (密码错误 请重试, "wrong
		// password, retry") cannot be judged by the English table and is a
		// word; a secret has ASCII in it.
		forced = false
	}
	// key: ca.crt and topologyKey: kubernetes.io/hostname name a field, not a
	// credential (see isFieldKeyName).
	if forced && state.isInValuePos && !state.twoWordKey && st.isPlainUnderFieldKey(prevClean, cleanToken) {
		forced = false
	}
	// "key" in prose is how a database names an index or a constraint:
	// MySQL's "Duplicate entry 'x' for key 'users.email'", Postgres'
	// "duplicate key value violates unique constraint", "ADD KEY
	// idx_order_id (order_id)" in a schema dump. The bare word forced the
	// token after it, so the index name was hidden on every duplicate-key
	// error. A token that reads as a database identifier made of words
	// (users.email, order_items.PRIMARY, idx_user_email; see
	// isIdentifierName, which also refuses a name that holds a sensitive word
	// such as api_key) is scored on its own instead. A random token, a
	// signature and any value after "key:" or "key=" keep the force.
	// The name may come in backticks or between escaped quotes (`idx_x`,
	// \'users.email\' in a mysqldump string); the framing is not part of it.
	if forced && !state.isInValuePos && strings.EqualFold(prevClean, "key") && st.isIdentifierName(strings.Trim(cleanToken, "`\\'\"")) {
		forced = false
	}
	// The scheme word is not the secret. Basic, AWS, QBox and NTLM are
	// freed above as short words, but Bearer, Digest and Negotiate are six
	// letters or more, so the key's forced slot hid the word and left the
	// credential after it to the rules below: "Authorization: Bearer abc123"
	// came out as "Authorization: [HIDDEN:…] abc123". Keep the word.
	if schemeSlot && lower.in(longAuthSchemes) {
		forced = false
	}
	// A token forced as the credential after a scheme word is a value even
	// outside value position: read as a key, "Bearer test-token-1" kept its
	// token because it holds the word token.
	schemeCredential := false
	if state.pendingBearer && len(cleanToken) >= minBearerCredentialLength {
		forced, schemeCredential = true, true
	}
	// After an authorization key the token behind Bearer is the credential
	// at any length: the 16-character floor above protects prose ("the
	// bearer of this note"), and there is no prose in the value slot of an
	// authorization key. It still has to look like a secret, so "Bearer
	// missing" and "Bearer token expired" keep their words, and a scheme
	// parameter (WWW-Authenticate: Bearer realm="api") is a pair, not a
	// credential.
	if state.bearerAfterKey && len(cleanToken) >= st.config.MinSecretLength && looksLikeSecretWord(cleanToken) &&
		!isISO8601Timestamp(cleanToken) && !isSchemeParameter(cleanToken) {
		forced, schemeCredential = true, true
	}
	// "Authorization: Basic <base64>" the same way: the credential is
	// base64 of user:password and can be short (119 of 120 random ones were
	// hidden by their score, "lena:jr0XQgUiZRF3" encoded was not). It is
	// hidden whatever its score, as long as it has the base64 shape; a
	// realm="..." after WWW-Authenticate: Basic has not.
	// A word that reads as English is not one ("auth = basic support").
	if state.pendingBasic && len(cleanToken) >= st.config.MinSecretLength && isBase64Body(strings.TrimRight(cleanToken, "=")) && strings.Count(cleanToken, "=") <= 2 &&
		!(isAllLetters(cleanToken) && st.calculateBigramAdjustment(lower.forBigrams()) < 0) {
		forced, schemeCredential = true, true
	}
	// Any other auth scheme written as "<Scheme> <credential>" after a
	// sensitive key the same way: "accessToken: QBox <ak>:<sig>=" and
	// "Authorization: QBox ..." (Qiniu, leak-radar repo-risks 2026-10-13 #2),
	// "Authorization: AWS <key>:<sig>", Hawk, SSWS, HMAC-SHA256. The scheme
	// word spends the key's forced slot and the credential after it went by
	// score, where its ':' read as a key/value split. The rule is general -
	// a capitalised word of letters, digits and dashes in the scheme slot
	// keeps the force on the next token - and the next token has to look like
	// a credential: 16 characters or more, with a digit or a symbol, not a
	// timestamp and not a name=value parameter of the scheme (realm="x" after
	// WWW-Authenticate: Basic, Credential=... after AWS4-HMAC-SHA256, id="..."
	// after Hawk), so "Authorization: Missing header", "password: Invalid
	// value" and "token: Expired 2026-10-23T14:15:31Z" keep their words.
	if state.pendingScheme && len(cleanToken) >= minBearerCredentialLength && looksLikeSecretWord(cleanToken) && !isISO8601Timestamp(cleanToken) && !isSchemeParameter(cleanToken) {
		forced, schemeCredential = true, true
	}
	// "my password is 123456": the sensitive word's forced slot goes to "is",
	// which the rule above frees as a short word, and the value after it
	// passed. Carry the force one token further, but only after a strong
	// secret word (password, token — not "key", which prose uses for anything)
	// and only onto something shaped like a secret: long enough, with a digit
	// or a symbol other than - . _ ' — so "the pass is valid.", "password is
	// incorrect" and "token is auto-generated" keep their words. Measured on
	// the prose in the Go and Python source trees, where "the key is base32"
	// and "api_key = api_key" were the false positives of a wider rule.
	if state.pendingSessionKey && st.isSessionTokenValue(cleanToken) {
		forced = true
	}
	if state.pendingAfterCopula {
		core := strings.TrimRightFunc(cleanToken, func(r rune) bool { return unicode.IsPunct(r) && r != '_' })
		if len(core) >= st.config.MinSecretLength && looksLikeSecretWord(core) {
			forced = true
		}
	}
	// The operators in isFallbackValue have two characters at most.
	if n := len(prevClean); n > 0 && n <= 2 && st.isFallbackValue(state, prevClean, token) {
		forced, schemeCredential = true, true
	}
	// A lone "=" or ":" after any sensitive key carries the force the same
	// way: "api_key = <value>", "client_secret = <value>" and "key =
	// <base64>" went by score alone, while "api_key=<value>" was hidden. The
	// value still has to look like a secret (see above), so "key = value",
	// "api_key = api_key if api_key is not None" and "the key = 3" keep
	// their words. The key is taken wherever it stands, since after a
	// prefix ("Header: api_key = x") it is in value position and is not
	// reported as a key.
	// The key check runs only on a lone separator: on every token it cost
	// 30% of throughput and four allocations.
	afterCopula := state.prevStrongSecretWord && (lower.in(copulaWords) || trimmed == "=") ||
		(trimmed == "=" || trimmed == ":") && prevClean != "" && st.isSensitiveKey(prevClean)
	// {"name": "password", "value": …} makes the value sensitive, but only the
	// pair that carries it: a "value" or "data" key, or a name that ends in
	// the word value (see isGenericValueKey), which spends the flag.
	// Other keys pass untouched and leave it armed, so
	// {"name": "password", "type": "string", "value": …} keeps its type and
	// still hides the value, and a word in prose after "name: password" is
	// not treated as a key.
	override := false
	if state.nextValueIsSensitive {
		if k, isPair := pairKey(trimmed); isPair && isGenericValueKey(k) {
			override = true
			state.nextValueIsSensitive = false
		}
	}
	state.twoWordKey = class.has(hasK) && st.isTwoWordKey(prevClean, trimmed)
	if state.twoWordKey && strings.IndexAny(trimmed, ":=") < len(trimmed)-1 && strings.ContainsAny(trimmed, ":=") {
		override = true // license key=winter
	}
	// An abbreviated commit hash under a commit/sha key (git_sha=a1b2c3d4e5f6,
	// "commit": "a1b2c3d4e5f6") is a public identifier. isGitHash only knows
	// the full 40 characters, and a 12-character hash scores above the
	// entropy threshold on its own, so without the key it stays hidden: bare
	// hex of that length can just as well be a secret.
	// A query tail glued to an earlier marker, ?token=[HIDDEN:x]&flag: on the
	// first pass maskURLParameters wrote a parameter without '=' as is, but on
	// a rescan the marker splits the URL and the tail arrives on its own, so
	// a random-looking flag was scored and hidden. Keep it as the first pass
	// did; a tail that carries '=' still goes through key=value scoring.
	afterMarker := state.afterMarker
	state.afterMarker = false
	var isKey bool
	if afterMarker && strings.HasPrefix(trimmed, "&") && !strings.Contains(trimmed, "=") {
		sb.WriteString(token)
	} else if (pairLike || state.pendingHashKey) && st.isShortHashUnderHashKey(trimmed, state.pendingHashKey) ||
		state.pendingAfterCopula && (st.isReference(cleanToken) || !class.has(hasQuote) && st.isCodeValue(trimmed)) && !st.matchesCustomRule(cleanToken) ||
		!forced && len(trimmed) >= 16 && (st.isTraceIDUnderKey(trimmed, state.pendingPairKey) ||
			isContentDigest(trimmed, state.pendingPairKey) && !st.matchesCustomRule(trimmed)) {
		sb.WriteString(token)
	} else {
		// A context word ("Error", "WARNING") lowers the threshold for the
		// token after it. In a log prefix that token is the thread or logger
		// name in brackets, and a name that reads as words kept only its
		// normal score: Sync in SyncWorker_3 scores 2.5 against the lowered
		// 2.3, so the thread name was hidden on every WARNING and ERROR line
		// of a Home Assistant log. Anything else in the brackets, and any
		// token not in brackets, is scored against the lowered threshold as
		// before.
		contextSensitive := state.pendingContextSensitive
		if contextSensitive && state.bracketAfterContext && st.readsAsWords(cleanToken) {
			contextSensitive = false
		}
		isKey = st.processTokenClass(token, class, forced, contextSensitive, state.isInValuePos || schemeCredential, state.isInValuePos && state.valueOfQuotedKey, override, sb, depth)
	}
	state.bracketAfterContext = false
	// sb is updated inside processTokenLogic

	// 2. Update Context State
	if isKey {
		state.pendingKeySensitive = true // Next token (value) will be redacted
		// Quoted keys only (JSON, dicts): unquoted "key: str" / "password:
		// bool" is a type annotation or a docstring line far more often than
		// data, measured on the Go and Python source trees.
		state.keyNamesSecret = strings.HasPrefix(trimmed, `"`) && st.keyNamesSecret(cleanToken)
		// Reset expectation since we found the key
		state.nextValueIsSensitive = false

		if isGenericKeyName {
			state.pendingGenericKey = true
		} else {
			state.pendingGenericKey = false
		}
	} else {
		// A non-key token consumes any pending key-sensitivity. Reset it
		// unconditionally (not only in value position) so a bare sensitive
		// word in prose — e.g. "password was rejected for user bob" — does not
		// force-redact the rest of the segment (B1). processTokenLogic above
		// already read the flag, so the first token after the key is still
		// redacted (keeping "password hunter2" detection); only later tokens
		// are freed.
		state.pendingKeySensitive = false

		// If we were waiting for the value of a Generic Key...
		if state.isInValuePos && state.pendingGenericKey {
			// Check if THIS value is a sensitive key name (e.g. "password")
			// cleanToken is the raw content of the value (e.g. "password")
			if st.isSensitiveKey(cleanToken) {
				// We found {"key": "password"}. The NEXT key-value pair should be sensitive.
				state.nextValueIsSensitive = true
			}
			state.pendingGenericKey = false
		}

		// "name" and "setting" are not sensitive words, so their key token
		// never reports isKey and the branch above never armed the check for
		// them: {"name": "password", "value": "x=hunter2"} leaked while the
		// same pair under "key" was hidden. A generic name followed by its
		// separator arms it here.
		if isGenericKeyName && (strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, "=")) {
			state.pendingGenericKey = true
		}

		// Compact JSON ({"key":"password"}) and logfmt (key=password) carry
		// the generic pair in one token, so the two-token path above never
		// sees it. Same rule: the next pair's value is sensitive.
		if pairLike {
			k, v, ok := splitCompactPair(trimmed)
			if !ok {
				k, v, ok = strings.Cut(trimmed, "=")
				k, v = trimQuotes(k), trimQuotes(v)
			}
			if ok && v != "" {
				lk := strings.ToLower(k)
				if (lk == "key" || lk == "name" || lk == "setting") && st.isSensitiveKey(v) {
					state.nextValueIsSensitive = true
				}
			}
		}
	}

	// Remember the auth scheme for exactly one token (see the forcing above).
	state.pendingBearer = lower.is("bearer")
	state.bearerAfterKey = state.pendingBearer && schemeSlot
	// "basic" is an ordinary English word; it is an auth scheme only in the
	// value slot of an authorization key ("Authorization: Basic",
	// "Proxy-Authorization: Basic"), so prose such as "basic
	// internationalization support" keeps its next word.
	state.pendingBasic = lower.is("basic") && schemeSlot
	state.pendingScheme = schemeSlot && isAuthSchemeWord(cleanToken)
	state.pendingAfterCopula = afterCopula
	state.prevStrongSecretWord = isKey && lower.in(strongSecretWords)

	endsPair := strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, "=")
	k, isPair := "", false
	if endsPair {
		k, isPair = pairKey(trimmed)
	}
	if isPair {
		state.pendingHashKey = isHashKeyName(k) && !st.isSensitiveKey(k)
		state.pendingPairKey = k
		state.pendingSessionKey = isSessionKey(k)
	} else {
		state.pendingPairKey = ""
		if trimmed == "=" || trimmed == ":" {
			state.pendingPairKey = prevClean
		}
		state.pendingHashKey = false
		state.pendingSessionKey = false
	}

	// Check if this token is a Context Keyword (e.g. "Error", "Failed")
	if lower.in(ContextKeywords) {
		state.pendingContextSensitive = true
	} else {
		state.pendingContextSensitive = false
	}

	// Fix: Detect separators attached to end of token (e.g. "key":)
	// This ensures the NEXT token is treated as a value.
	hasSuffixSep := endsPair || class.has(hasWide) && strings.HasSuffix(trimmed, fullWidthColon)

	if trimmed == ":" || trimmed == "=" {
		state.isInValuePos = true
		state.valueOfQuotedKey = state.lastTokenQuoted
	} else if hasSuffixSep {
		state.isInValuePos = true
		state.valueOfQuotedKey = trimmed[0] == '"' || trimmed[0] == '\''
	} else if trimmed != "" {
		// Reset if it was a normal token (key or value)
		state.isInValuePos = false
	}
	state.lastTokenQuoted = trimmed != "" && (trimmed[0] == '"' || trimmed[0] == '\'')
}

// isSCPTarget reports whether val, the part after the colon in
// user@host:val, is what scp, git and ssh put there rather than a password:
// a path (/var/log/app.log, ~/notes.txt, org/repo.git, notes.txt) or a port
// (8080).
func isSCPTarget(val string) bool {
	if val == "" || val[0] == '/' || val[0] == '~' || strings.IndexByte(val, '/') >= 0 || strings.HasSuffix(val, ".git") || isFileName(val) {
		return true
	}
	for i := 0; i < len(val); i++ {
		if !isASCIIDigit(val[i]) {
			return false
		}
	}
	return true
}
