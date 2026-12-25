package scanner

import (
	"strings"
	"testing"
)

func TestFieldKeyKeepsPlainValue(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		"key: ca.crt",
		"- key: ca.crt",
		"topologyKey: kubernetes.io/hostname",
		"matchLabelsKey: matchLabelsValue",
		`{"key":"node-role.kubernetes.io/control-plane","operator":"Exists"}`,
		`{"name": "bob", "key": "tls.crt"}`,
		`cache_key="users.list"`,
		`"cache_key=users.list"`,
		"level=info partition-key=user_id",
		`requestsKey: "0"`,
		"key: 443,",
		"key: tls.key",
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}

func TestFieldKeyStillHidesSecrets(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, tc := range []struct{ line, secret string }{
		// not plain words
		{"key: hunter2", "hunter2"},
		{"key=hunter2", "hunter2"},
		{`{"key":"hunter2"}`, "hunter2"},
		{"topologyKey: Wintermonkey73", "Wintermonkey73"},
		{"key: 123456", "123456"},
		{"key: winter!", "winter!"},
		{"key=QZXJKVBWPT", "QZXJKVBWPT"},
		{"key: AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"key: nested_secret", "nested_secret"},
		{"key: hunter2.txt", "hunter2"},
		{"key: .txt", ".txt"},
		{"key: win!ter.txt", "win!ter"},
		// the key is the credential
		{"api_key: winter", "winter"},
		{"apiKey=winter", "winter"},
		{"apikey: winter", "winter"},
		{"secretKey: winter", "winter"},
		{`"privateKey": "winter"`, "winter"},
		{`{"accessKey":"winter"}`, "winter"},
		{"encryption_key=winter", "winter"},
		{"ssh-key: winter", "winter"},
		{"auth_key: winter", "winter"},
		// the same written as two words
		{"license key: winter", "winter"},
		{"the api key=winter", "winter"},
		{"access key:winter", "winter"},
		{`private key: "winter"`, "winter"},
		// {"key": "password"} still makes the next value sensitive
		{`{"key":"password","value":"winter"}`, "winter"},
	} {
		if out := st.ScanAndRedact(tc.line); strings.Contains(out, tc.secret) {
			t.Errorf("kept %q: %s", tc.secret, out)
		}
	}
}

// TestFieldKeyOfTheUserStaysSensitive: a key the user named keeps forcing its
// value.
func TestFieldKeyOfTheUserStaysSensitive(t *testing.T) {
	listed := campaignConfig()
	listed.SensitiveKeys = append(append([]string{}, listed.SensitiveKeys...), "topologykey")
	if out := NewScanner(listed).ScanAndRedact("topologyKey: winter"); strings.Contains(out, "winter") {
		t.Errorf("listed key: %s", out)
	}
	matched := campaignConfig()
	matched.SensitiveKeyPatterns = []string{"^topology"}
	if out := NewScanner(matched).ScanAndRedact("topologyKey: winter"); strings.Contains(out, "winter") {
		t.Errorf("key matched by a pattern: %s", out)
	}
}
