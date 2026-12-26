package scanner

import (
	"strings"
	"testing"
)

const (
	rulesOnlyRandom = "8Kd02mQxZ7pLw4Rt"
	rulesOnlyGitHub = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	rulesOnlyAWS    = "AKIAIOSFODNN7EXAMPLE"
	rulesOnlyJWT    = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	rulesOnlyBot    = "110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawx"
	rulesOnlyKey    = "MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBANNVDgaquct28dr5"
)

func rulesOnlyState(change func(*Config)) *configState {
	cfg := DefaultConfig()
	cfg.Salt = []byte("0123456789abcdef0123456789abcdef")
	cfg.EntityTypeLabels = true
	cfg.DisableEntropy = true
	if change != nil {
		change(&cfg)
	}
	return buildConfigState(cfg)
}

// A value that only looks random is hidden by default and written as it is
// with rules only.
func TestRulesOnlyKeepsRandomLookingValues(t *testing.T) {
	rules, scored := rulesOnlyState(nil), rulesOnlyState(func(c *Config) { c.DisableEntropy = false })
	for _, line := range []string{
		"session " + rulesOnlyRandom + " started",
		"error " + rulesOnlyRandom,
		"error 123e4567-e89b-42d3-a456-426614174000",
		`x="` + rulesOnlyRandom + `"`,
		"curl -u lena:" + rulesOnlyRandom + " https://x.example",
		"https://x.example/a?q=" + rulesOnlyRandom,
		"https://x.example/v1/" + rulesOnlyRandom + rulesOnlyRandom + "/chat",
		`b'\x8a\x91\xfe\x01\x99\xaa'`,
		"blob " + strings.Repeat("QUJDZGVm", 9) + "QQ==",
	} {
		if got := rules.ScanAndRedact(line); got != line {
			t.Errorf("rules only changed %q to %q", line, got)
		}
		if got := scored.ScanAndRedact(line); got == line {
			t.Errorf("the default no longer hides %q, so it shows nothing here", line)
		}
	}
}

func TestRulesOnlyHidesNamedValues(t *testing.T) {
	st := rulesOnlyState(func(c *Config) {
		if err := c.ApplyCustomRegexes([]CustomRegexConfig{{Pattern: `^EMP-\d{6}$`, Name: "emp"}}); err != nil {
			t.Fatal(err)
		}
	})
	for _, tc := range []struct{ line, secret, label string }{
		{"password=winter", "winter", "key"},
		{"password is " + rulesOnlyRandom, rulesOnlyRandom, "key"},
		{`{"api_key": "` + rulesOnlyRandom + `"}`, rulesOnlyRandom, "key"},
		{"Authorization: Bearer " + rulesOnlyRandom, rulesOnlyRandom, "key"},
		{"https://x.example/a?key=" + rulesOnlyRandom + "&b=1", rulesOnlyRandom, "key"},
		{"postgres://app:winter@db/x", "winter", ""},
		{"paid with 4111 1111 1111 1111", "4111 1111 1111 1111", "card"},
		{"call +447700900123 now", "447700900123", "phone"},
		{"mail lena.becker@example.com now", "lena.becker@example.com", "email"},
		{"dob=1986-12-01", "1986-12-01", "dob"},
		{"id EMP-123456 left", "EMP-123456", "emp"},
	} {
		got := st.ScanAndRedact(tc.line)
		if strings.Contains(got, tc.secret) || !strings.Contains(got, "[HIDDEN:"+tc.label) {
			t.Errorf("%q gave %q, want %q hidden as %q", tc.line, got, tc.secret, tc.label)
		}
	}
}

// By default the score hides an issuer token that is glued to something else.
// With rules only its format has to be enough, and the rest of the line stays.
func TestRulesOnlyHidesFormatsAnywhere(t *testing.T) {
	st := rulesOnlyState(nil)
	for label, token := range map[string]string{
		"github-token": rulesOnlyGitHub, "aws-key": rulesOnlyAWS, "jwt": rulesOnlyJWT, "telegram-bot-token": rulesOnlyBot,
	} {
		marker := st.ScanAndRedact(token)
		if !strings.HasPrefix(marker, "[HIDDEN:"+label+":") {
			t.Fatalf("%s alone gave %q", label, marker)
		}
		for _, form := range []string{
			"%", "https://x.example/a?q=%&b=1", "https://x.example/v1/%/chat", "GET /cb?code=% HTTP/1.1",
			"a/%", "got %.", "(%)", `x="%"`, `msg="got % now"`, `a\n%\nb`, "next=%3D%", "a,%,b", "% and %",
		} {
			line := strings.ReplaceAll(form, "%3D", "\x00")
			line = strings.ReplaceAll(line, "%", token)
			line = strings.ReplaceAll(line, "\x00", "%3D")
			want := strings.ReplaceAll(line, token, marker)
			if got := st.ScanAndRedact(line); got != want {
				t.Errorf("%q\n gave %q\n want %q", line, got, want)
			}
		}
	}
	if got := st.ScanAndRedact("https://api.telegram.org/bot" + rulesOnlyBot + "/getMe"); strings.Contains(got, rulesOnlyBot) || !strings.Contains(got, "/bot[HIDDEN:") {
		t.Errorf("a Telegram token in a path: %q", got)
	}
	for _, line := range []string{
		"XAKIAIOSFODNN7EXAMPLE", rulesOnlyAWS + "99", "ghp_short", "eyJhbGciOiJIUzI1NiJ9", "at 12:30:45 AM",
	} {
		if got := st.ScanAndRedact(line); got != line {
			t.Errorf("%q is no issuer token, got %q", line, got)
		}
	}
}

func TestRulesOnlyKeepsSafeRegexMatches(t *testing.T) {
	st := rulesOnlyState(func(c *Config) {
		if err := c.ApplySafeRegexes([]CustomRegexConfig{{Pattern: "^" + rulesOnlyAWS + "$"}}); err != nil {
			t.Fatal(err)
		}
	})
	line := "https://x.example/a?q=" + rulesOnlyAWS + " " + rulesOnlyAWS
	if got := st.ScanAndRedact(line); got != line {
		t.Errorf("a safe value was hidden: %q", got)
	}
}

func TestRulesOnlyHidesPrivateKeyBody(t *testing.T) {
	st := rulesOnlyState(nil)
	last := "ZrLXDM7u6vyRSMc="
	for name, text := range map[string]string{
		"block":         "-----BEGIN PRIVATE KEY-----\n" + rulesOnlyKey + "\n" + last + "\n-----END PRIVATE KEY-----\nstarted",
		"crlf":          "-----BEGIN RSA PRIVATE KEY-----\r\n" + rulesOnlyKey + "\r\n" + last + "\r\n-----END RSA PRIVATE KEY-----\r\nstarted",
		"yaml":          "tls.key: |\n  -----BEGIN EC PRIVATE KEY-----\n  " + rulesOnlyKey + "\n  " + last + "\n  -----END EC PRIVATE KEY-----\nstarted",
		"diff":          "+-----BEGIN PRIVATE KEY-----\n+" + rulesOnlyKey + "\n+" + last + "\n+-----END PRIVATE KEY-----\nstarted",
		"one line":      `loaded -----BEGIN PRIVATE KEY-----\n` + rulesOnlyKey + `\n` + last + `\n-----END PRIVATE KEY-----\n started`,
		"json":          `{"pem":"-----BEGIN RSA PRIVATE KEY-----\n` + rulesOnlyKey + `\n` + last + `\n-----END RSA PRIVATE KEY-----\n","msg":"started"}`,
		"cut":           `loaded -----BEGIN PRIVATE KEY-----\n` + rulesOnlyKey + "\nstarted",
		"timestamps":    "12:00:01 -----BEGIN PRIVATE KEY-----\n12:00:01 " + rulesOnlyKey + "\n12:00:01 -----END PRIVATE KEY-----\nstarted",
		"other between": "-----BEGIN PRIVATE KEY-----\n" + rulesOnlyKey + "\nGET /health 200\n" + rulesOnlyKey + "\n-----END PRIVATE KEY-----\nstarted",
	} {
		got := st.ScanAndRedactText(text)
		if strings.Contains(got, rulesOnlyKey[:20]) || strings.Contains(got, last[:10]) {
			t.Errorf("%s: a part of the key is left:\n%s", name, got)
		}
		if !strings.Contains(got, "started") || strings.Count(got, "\n") != strings.Count(text, "\n") {
			t.Errorf("%s: the text around the key changed:\n%s", name, got)
		}
	}

	pgp := "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: 2\n\n" + rulesOnlyKey + "\n-----END PGP PRIVATE KEY BLOCK-----"
	if got := st.ScanAndRedactText(pgp); strings.Contains(got, rulesOnlyKey[:20]) || !strings.Contains(got, "Version: 2") {
		t.Errorf("a PGP key gave\n%s", got)
	}
	prefixed := "-----BEGIN PRIVATE KEY-----\nuser=anna password=winter " + rulesOnlyKey
	if got := st.ScanAndRedactText(prefixed); strings.Contains(got, "winter") || strings.Contains(got, rulesOnlyKey[:20]) || !strings.Contains(got, "user=anna") {
		t.Errorf("the text before a key line gave\n%s", got)
	}

	kept := "-----BEGIN CERTIFICATE-----\n" + rulesOnlyKey + "\n-----END CERTIFICATE-----"
	if got := st.ScanAndRedactText(kept); got != kept {
		t.Errorf("a certificate is public, got\n%s", got)
	}
	prose := "no -----BEGIN PRIVATE KEY----- line found in the file"
	if got := st.ScanAndRedactText(prose); got != prose {
		t.Errorf("a sentence about a key changed: %q", got)
	}
}

// Unlike the older switches, "false" counts too: a variable wins over the
// policy file, in both directions.
func TestRulesOnlyEnv(t *testing.T) {
	for raw, want := range map[string]bool{"true": true, "1": true, "false": false, "0": false} {
		t.Setenv("PII_DISABLE_ENTROPY", raw)
		for _, file := range []bool{false, true} {
			cfg := DefaultConfig()
			cfg.DisableEntropy = file
			if got := ApplyEnvOverrides(cfg).DisableEntropy; got != want {
				t.Errorf("PII_DISABLE_ENTROPY=%q over %v gave %v", raw, file, got)
			}
		}
	}
	t.Setenv("PII_DISABLE_ENTROPY", "")
	cfg := DefaultConfig()
	if cfg.DisableEntropy {
		t.Error("the mode must be off by default")
	}
	cfg.DisableEntropy = true
	if !ApplyEnvOverrides(cfg).DisableEntropy {
		t.Error("an empty variable must keep what the policy file says")
	}
}
