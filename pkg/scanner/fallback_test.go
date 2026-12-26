package scanner

import (
	"strings"
	"testing"
)

func TestFallbackAfterSensitiveKeyRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		`password: process.env.DB_PASSWORD || "winter73"`,
		`password: process.env.DB_PASSWORD || 'winter73',`,
		`const password: string = process.env.DB_PASSWORD ?? "winter73";`,
		`{password: process.env["DB_PASSWORD"] || "winter73", user: "bob"}`,
		`password = ENV["DB_PASSWORD"] || "winter73"`,
		`password ||= "winter73"`,
		`password = os.getenv("DB_PASSWORD") or "winter73"`,
		`password=os.getenv("DB_PASSWORD") or "winter73"`,
		`password: str = os.getenv("DB_PASSWORD") or "winter73"`,
		`{"password": os.getenv("DB_PASSWORD") or "winter73"}`,
		`{"password" : os.getenv("DB_PASSWORD") or "winter73"}`,
		`password = args.password or os.getenv("DB_PASSWORD") or "winter73"`,
		`$password = getenv('DB_PASSWORD') ?: 'winter73';`,
		`password=${DB_PASSWORD} || "winter73"`,
		`{"line":"password: process.env.DB_PASSWORD || \"winter73\""}`,
		// a plain word is hidden as well: the key says what it is
		strings.ReplaceAll(`password = os.getenv("DB_PASSWORD") or "winter73"`, "73", ""),
	} {
		if out := st.ScanAndRedact(line); strings.Contains(out, "winter") {
			t.Errorf("kept: %s", out)
		}
	}
}

func TestFallbackLookalikeKept(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		`password = os.getenv("DB_PASSWORD") or ""`,
		`password = os.getenv("DB_PASSWORD") or "none"`,
		`password = process.env.DB_PASSWORD || undefined`,
		`password = process.env.DB_PASSWORD || "${OTHER_PASSWORD}"`,
		`user = process.env.DB_USER || "winter"`,
		`{"password": os.getenv("DB_PASSWORD"), "user": os.getenv("DB_USER") or "winter"}`,
		`login(password=os.getenv("DB_PASSWORD"), user=name or "winter")`,
		`if password == "" || user == "winter" {`,
		`if (!password || !token) return "winter"`,
		`password: must be "plain" or "hashed"`,
		`password is wrong or "winter" is unknown`,
		`sortKey = opts.key || "name"`,
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}
