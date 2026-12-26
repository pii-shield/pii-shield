package scanner

import (
	"math/rand"
	"strings"
	"testing"
)

func TestLongKeyNamesAreSensitive(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, key := range []string{
		"OPSGENIE_API_KEY", "CLOUDFLARE_API_KEY", "opsgenie_api_key", "launchdarkly-access-key",
		"BACKBLAZE_B2_ENCRYPTION_KEY", "OPSGENIE_API_KEY_2", "spring.cloudflare.api-key",
		"cloudflareApiKey", "huggingfaceAccessKey", "launchdarklyAdminPassword", "azureOpenaiClientSecret",
		"K8S_CLIENT_SECRET", "K8S_ENCRYPTION_KEY",
	} {
		for _, val := range []string{"winter73", "7c1e0b52-93fd-4a68-b7d4-2e5f8a90c613"} {
			for _, line := range []string{key + "=" + val, key + `: "` + val + `"`, `{"` + key + `":"` + val + `"}`} {
				if out := st.ScanAndRedact(line); strings.Contains(out, val) || !strings.Contains(out, key) {
					t.Errorf("%s: %s", line, out)
				}
			}
		}
	}
}

func TestEndsInSecretWords(t *testing.T) {
	for _, key := range []string{"k8sEncryptionKey", "backblazeB2ApiKey", "K8S_CLIENT_SECRET", "API_KEY_2"} {
		if !endsInSecretWords(key) {
			t.Errorf("%q not taken for the name of a secret", key)
		}
	}
	for _, key := range []string{
		"", "key", "KEY", "API", "_API_KEY", "API__KEY", "x!_API_KEY", "password", "Token",
		"heavy_minus_sign", "BACKBLAZE_PARTITION_KEY", "xK9mQ2vLpT_API_KEY", "9f8a7c6b5d_API_KEY",
		"OPSGENIE_API_KEY_COUNT", strings.Repeat("A", 200) + "_API_KEY",
	} {
		if endsInSecretWords(key) {
			t.Errorf("%q taken for the name of a secret", key)
		}
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	r := rand.New(rand.NewSource(1))
	for range 20000 {
		b := make([]byte, 16+r.Intn(48))
		for i := range b {
			b[i] = alphabet[r.Intn(len(alphabet))]
		}
		if endsInSecretWords(string(b)) {
			t.Errorf("random %q taken for a name", b)
		}
	}
}

func TestQuotedConnectionString(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, val := range []string{"winter73", "Qm7xT2vLp9KdR4sWz8Yb1NcF6hJ3gA5eU0iOqXtVwBk="} {
		for _, conn := range []string{
			"Endpoint=sb://acme.example.net/;SharedAccessKey=%",
			"Endpoint=https://acme.example.net;Id=4kfm;Secret=%",
			"jdbc:sqlserver://db.example.net:1433;user=app;password=%;encrypt=true",
			"jdbc:sqlserver://db.example.net:1433;user=app;password=%",
		} {
			before, after, _ := strings.Cut(conn, "%")
			for _, frame := range [][2]string{{`"`, `"`}, {`CONN="`, `"`}, {`CONN='`, `'`}, {`{"conn":"`, `"}`}, {`{"conn": "`, `", "n": 1}`}, {`conn: "`, `"`}} {
				line := frame[0] + before + val + after + frame[1]
				want := frame[0] + before + "[HIDDEN:"
				if out := st.ScanAndRedact(line); !strings.HasPrefix(out, want) || !strings.HasSuffix(out, "]"+after+frame[1]) {
					t.Errorf("%s: %s", line, out)
				}
			}
		}
	}
	for _, line := range []string{
		`"https://example.com/a;b/c"`,
		`"https://example.com/docs;v=2/index.html"`,
		`{"url":"https://example.com/a?x=1;y=2"}`,
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("%s changed: %s", line, out)
		}
	}
}

// A name matched by the user's own pattern is a key even when it scores like a
// random token; a random token that a broad pattern matches is still hidden.
func TestPatternNamesLongKey(t *testing.T) {
	oldCfg := activeCfg()
	defer UpdateConfig(oldCfg)
	cfg := campaignConfig()
	if err := cfg.ApplySensitiveKeyPatterns([]string{"key"}); err != nil {
		t.Fatal(err)
	}
	UpdateConfig(cfg)

	for _, key := range []string{"LAUNCHDARKLY_KEY", "launchDarklySdkKey", "LAUNCHDARKLY_SDK_KEY_2", "launch-darkly.key2", "public_key"} {
		for _, format := range []string{"%s=winter", "%s: winter", `{"%s": "winter"}`, `{"%s":"winter"}`} {
			in := strings.Replace(format, "%s", key, 1)
			out := ScanAndRedact(in)
			if strings.Contains(out, "winter") || !strings.Contains(out, key) {
				t.Errorf("ScanAndRedact(%q) = %q", in, out)
			}
		}
	}

	for _, secret := range []string{"xK9mQ2vLpT_KEYzR4wB8", "kXqWzRtPmNkeyVbGhJd", "Kx7mQ2vLkey9TzR4wB8nYc3", "XQ7ZKEYP2MLW9RTB_4KD8"} {
		if out := ScanAndRedact("sent " + secret + " now"); strings.Contains(out, secret) {
			t.Errorf("a random token passed as a name: %q", out)
		}
	}
}

func TestIsWrittenAsName(t *testing.T) {
	for key, want := range map[string]bool{
		"LAUNCHDARKLY_KEY":       true,
		"launch-darkly.key2":     true,
		"launchDarklySdkKey":     true,
		"LAUNCHDARKLY_SDK_KEY_2": true,

		"":                                  false,
		"launchdarklykey":                   false, // one word
		"LAUNCHDARKLY_KEY123":               false, // more than two digits
		"launch__key":                       false, // an empty word
		"LAunch_KEY":                        false, // mixed case
		"kXqWzRt_key":                       false, // joined words too short
		"L4UNCH_KEY":                        false, // a digit inside a word
		strings.Repeat("name_", 30) + "key": false, // longer than maxKeyNameLen
	} {
		if got := isWrittenAsName(key); got != want {
			t.Errorf("isWrittenAsName(%q) = %v, want %v", key, got, want)
		}
	}
}
