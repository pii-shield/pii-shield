package scanner

import (
	"math/rand"
	"strings"
	"testing"
)

// plainTokenConfigs are the settings that decide what the fast path may pass.
func plainTokenConfigs() map[string]Config {
	with := func(change func(*Config)) Config {
		cfg := campaignConfig()
		change(&cfg)
		return cfg
	}
	return map[string]Config{
		"default":         with(func(*Config) {}),
		"low threshold":   with(func(c *Config) { c.EntropyThreshold = 2.4 }),
		"high confidence": with(func(c *Config) { c.ConfidenceThreshold = 1.5 }),
		"short secrets":   with(func(c *Config) { c.MinSecretLength = 2; c.EntropyThreshold = 1 }),
		"own keys":        with(func(c *Config) { c.SensitiveKeys = []string{"block", "44", "author"} }),
		"key patterns":    with(func(c *Config) { c.SensitiveKeyPatterns = []string{`^block$`} }),
		"no bigrams":      with(func(c *Config) { c.DisableBigramCheck = true }),
		"no entropy":      with(func(c *Config) { c.DisableEntropy = true }),
		"custom rule": with(func(c *Config) {
			c.ApplyCustomRegexes([]CustomRegexConfig{{Pattern: `^\d{4}$`, Name: "pin"}})
		}),
	}
}

// TestPlainTokenMatchesFullPath: the fast path never changes the output. The
// lines are random sequences of words that change how the next token is read,
// plain tokens, and random runs that look like them.
func TestPlainTokenMatchesFullPath(t *testing.T) {
	vocabulary := strings.Fields(`
		password Password pass token key KEY auth pw pwd PWD db_pwd secret author keycode name setting value
		is was = : error Error Failed WARNING invalid denied Bearer bearer Basic Digest QBox Authorization:
		password: password= key= trace_id= trace_id: commit commit: sid: Set-Cookie: session_id= name: "name":
		"password": "value": "x" 'y' name=password {"key":"secret"} [HIDDEN:abc123] [HIDDEN:abc123]&flag ( [ ) ] , { }
		Received block of size from user the Tuesday Tuesday. SyncWorker Connection qwrtpsdfgh Xkqzvbnmtr
		zxcvbnmasdfghjklqwer hunter hunterhunter swordfish info INFO:root:password INFO:auth:User
		0 7 44 6952 123456 1234567890 67108864 9876543210 2015-10-18 17:41:44 17:41:44.747 10.251.73.220 12:3456789
		1/2/3 1:2:3:4:5:6 12://34 192.168.0.1:8080 -1 -- . .. / : 1. 12- 4111111111111111 2125551234 1732000000.123`)
	vocabulary = append(vocabulary, "password is", "password [HIDDEN:abc123] is")
	const letters, digits = "abcdefghijklmnopqrstuvwxyz", "0123456789.-/:"
	for name, cfg := range plainTokenConfigs() {
		t.Run(name, func(t *testing.T) {
			fast, full := buildConfigState(cfg), buildConfigState(cfg)
			full.plainTokens = false
			compare := func(in string) {
				if got, want := fast.ScanAndRedact(in), full.ScanAndRedact(in); got != want {
					t.Fatalf("the paths differ\n  line %q\n  fast %q\n  full %q", in, got, want)
				}
			}
			// A commit key reaches past one token, which random lines seldom show.
			compare("commit: 1. 9876543210 x")
			compare("pass commit: is 2125551234 name: author")
			rng := rand.New(rand.NewSource(20261225))
			run := func(alphabet string) string {
				b := make([]byte, 1+rng.Intn(maxPlainToken+2))
				for i := range b {
					b[i] = alphabet[rng.Intn(len(alphabet))]
				}
				return string(b)
			}
			for i := 0; i < 4000; i++ {
				var line strings.Builder
				for n := 1 + rng.Intn(8); n > 0; n-- {
					switch rng.Intn(8) {
					case 0:
						line.WriteString(run(letters))
					case 1:
						w := run(letters)
						line.WriteString(strings.ToUpper(w[:1]) + w[1:])
					case 2:
						line.WriteString(run(digits))
					default:
						line.WriteString(vocabulary[rng.Intn(len(vocabulary))])
					}
					if rng.Intn(10) > 0 {
						line.WriteByte(' ')
					}
				}
				compare(line.String())
			}
		})
	}
}

// TestPlainTokenKeepsKeyWords: a word that makes the next token a secret is
// not a plain one.
func TestPlainTokenKeepsKeyWords(t *testing.T) {
	st := buildConfigState(campaignConfig())
	for _, word := range []string{"password", "Password", "pw", "Pw", "key", "auth", "error", "Failed", "bearer", "Bearer"} {
		var sb strings.Builder
		if st.passPlainToken(word, &sb, &segmentState{}, 0) {
			t.Errorf("%q took the fast path", word)
		}
	}
	for _, word := range []string{"block", "Received", "6952", "17:41:44", "2015-10-18"} {
		var sb strings.Builder
		if !st.passPlainToken(word, &sb, &segmentState{}, 0) || sb.String() != word {
			t.Errorf("%q did not take the fast path", word)
		}
	}
}
