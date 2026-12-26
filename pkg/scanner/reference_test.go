package scanner

import (
	"math/rand"
	"strings"
	"testing"
)

func TestReferenceAfterSensitiveKeyKept(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		"password=${DB_PASSWORD}",
		"password: ${DB_PASSWORD}",
		`DB_PASSWORD: "${DB_PASSWORD}"`,
		"password = ${DB_PASSWORD}",
		`password = "${DB_PASSWORD}"`,
		"- password: ${db.password}",
		"password: ${DB_PASSWORD} # from the vault",
		"docker run -e PASSWORD=${DB_PASSWORD} -p 80:80 app",
		"password=${DB_PASSWORD} user=bob",
		"password: {{ .Values.db.password }}",
		`password: "{{ .Values.db.password }}"`,
		"password: {{- $.Values.password -}}",
		"token: ${{ secrets.GITHUB_TOKEN }}",
		"Authorization: Bearer {{ .Values.apiToken }}",
		`{"password":"${DB_PASSWORD}","token":"{{ api_token }}"}`,
		"api_key=process.env.GROQ_API_KEY",
		"apiKey: process.env.GROQ_API_KEY,",
		"password = process.env.PASSWORD",
		"password=$DB_PASSWORD",
		"password = $DB_PASSWORD",
		`password: "$DB_PASSWORD2"`,
		"set PASSWORD=%DB_PASSWORD%",
		`curl -H "apikey: $API_KEY" https://api.example.com/v1`,
		`curl -H "Authorization: Bearer $API_TOKEN" https://api.example.com/v1`,
		"postgres://app:$DB_PASSWORD@db.example.com/orders",
		"postgres://app:%DB_PASS%@db.example.com/orders",
		"- name: DB_PASSWORD\n  value: ${DB_PASSWORD}\n",
	} {
		if out := st.ScanAndRedactText(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}

func TestReferenceLookalikeStillRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, tc := range []struct{ line, secret string }{
		// more than a reference
		{"password=${DB_PASSWORD:-hunter2}", "hunter2"},
		{"password=${DB_PASSWORD}hunter2", "hunter2"},
		{"password=${DB_PASSWORD} hunter2", "hunter2"},
		{`password: "${PREFIX}hunter2"`, "hunter2"},
		{"password=hunter2${SUFFIX}", "hunter2"},
		{`password="{{ .Values.password | default hunter2 }}"`, "hunter2"},
		{"password=process.env.DB_PASSWORDhunter2", "hunter2"},
		{"password=process.env.DB_PASSWORD||hunter2", "hunter2"},
		{"secret: ${DB_PASSWORD}, password=hunter2", "hunter2"},
		// no name of a variable inside
		{"password={hunter2}", "hunter2"},
		{`password="${hunter2}"`, "hunter2"},
		{`password="{{ hunter2 }}"`, "hunter2"},
		{`password="${xK9mQ2vLpT}"`, "xK9mQ2vLpT"},
		{`password="${DB_xK9mQ2vLpT}"`, "xK9mQ2vLpT"},
		{`password="${QZXJKVBWPTQ}"`, "QZXJKVBWPTQ"},
		{`password="${DB_PASSWORD_1987}"`, "1987"},
		{`password="${DB_}"`, "DB_"},
		{`password="${DB-PASSWORD}"`, "DB-PASSWORD"},
		{`password="${_}"`, "${_}"},
		{`password="${DB_PASSWORD"`, "DB_PASSWORD"},
		{`password="{DB_PASSWORD}"`, "DB_PASSWORD"},
		{"password=process.env.xK9mQ2vLpT", "xK9mQ2vLpT"},
		// no braces
		{"password=$WINTER_SUN", "WINTER_SUN"},
		{"password=$db_password", "db_password"},
		{"password=$PASSWORD1987", "1987"},
		{"password=$DB_PASSWORD_1987", "1987"},
		{"password=$DB_PASSWORDhunter2", "hunter2"},
		{"password=$DB_PASSWORD-hunter2", "hunter2"},
		{"password=hunter2$DB_PASSWORD", "hunter2"},
		{"password=$TOKEN_XKQZJVWP", "XKQZJVWP"},
		{"password=%DB_PASSWORD", "DB_PASSWORD"},
		{"password=%WINTER_SUN%", "WINTER_SUN"},
		{"password=%DB_PASSWORD%hunter2", "hunter2"},
		{"postgres://app:$WINTER_SUN@db/orders", "WINTER_SUN"},
		{"postgres://app:hunter2$DB_PASSWORD@db/orders", "hunter2"},
	} {
		if out := st.ScanAndRedact(tc.line); strings.Contains(out, tc.secret) {
			t.Errorf("kept %q: %s", tc.secret, out)
		}
	}
}

// TestReferenceCustomRuleWins: a user who hides references with a rule of
// their own keeps them hidden.
func TestReferenceCustomRuleWins(t *testing.T) {
	cfg := campaignConfig()
	if err := cfg.ApplyCustomRegexes([]CustomRegexConfig{{Pattern: `DB_PASSWORD`, Name: "VAR"}}); err != nil {
		t.Fatal(err)
	}
	st := NewScanner(cfg)
	for _, line := range []string{"password=${DB_PASSWORD}", `password: "${DB_PASSWORD}"`, "password = process.env.DB_PASSWORD", "password=$DB_PASSWORD", "postgres://app:$DB_PASSWORD@db/orders"} {
		if out := st.ScanAndRedact(line); out == line {
			t.Errorf("kept: %s", out)
		}
	}
}

// TestReferenceRandomNames: at most 1 in 1 000 random tokens with a digit in
// them pass as the name of a variable.
func TestReferenceRandomNames(t *testing.T) {
	st := NewScanner(campaignConfig())
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	r := rand.New(rand.NewSource(1))
	const n = 20000
	kept := 0
	for range n {
		b := make([]byte, 10+r.Intn(23))
		for i := range b {
			b[i] = alphabet[r.Intn(len(alphabet))]
		}
		if st.isReference("${" + string(b) + "}") {
			kept++
		}
	}
	if kept > n/1000 {
		t.Errorf("%d of %d random names pass", kept, n)
	}
}
