package scanner

import (
	"strings"
	"testing"
	"time"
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
		// "or" after an unquoted key and a colon, when the operand is code
		`password: os.getenv("DB_PASSWORD") or "winter73"`,
		`password : os.getenv("DB_PASSWORD") or "winter73"`,
		`password:os.getenv("DB_PASSWORD") or "winter73"`,
		`password: get_secret("db") or 'winter73'`,
		`password: env["DB_PASSWORD"] or "winter73"`,
		`password: settings.DB_PASSWORD or "winter73"`,
		`password: ${DB_PASSWORD} or "winter73"`,
		`{"line":"password: os.getenv(\"DB_PASSWORD\") or \"winter73\""}`,
		`ERROR app: password: os.getenv("DB_PASSWORD") or "winter73"`,
		`password: {{ .Values.password }} or "winter73"`,
		`password = (os.getenv("DB_PASSWORD") or "winter73")`,
		`config["password"] = os.getenv("DB_PASSWORD") or "winter73"`,
		`'password' => env('DB_PASSWORD') ?: 'winter73',`,
		`api_key: Optional[str] = os.getenv("API_KEY") or "winter73"`,
		// no quotes
		`password: process.env.DB_PASSWORD || winter73`,
		`password = process.env.DB_PASSWORD || winter73;`,
		`password=${DB_PASSWORD} || winter73`,
		`password = os.getenv("DB_PASSWORD") or winter73`,
		`password: os.getenv("DB_PASSWORD") or winter73`,
		`$password = getenv('DB_PASSWORD') ?: winter73;`,
		`password = process.env.DB_PASSWORD ?? winter!sun`,
		"password = process.env.DB_PASSWORD || `winter73`",
		// a plain word is hidden as well: the key says what it is
		strings.ReplaceAll(`password: os.getenv("DB_PASSWORD") or "winter73"`, "73", ""),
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
		`password: plain or "hashed"`,
		`password: "plain" or "hashed"`,
		`password: use e.g. "plain" or "hashed"`,
		// without quotes most operands are code
		`password = args.password || fallback`,
		`password = args.password || password2`,
		`password = args.password || server2.fallback`,
		`password = args.password || DEFAULT_PASSWORD`,
		`password = args.password || $default`,
		`password = args.password || parsed.hosted?.committish`,
		`password = args.password || sha256("x")`,
		`password = args.password || ${OTHER_PASSWORD}`,
		`password=$DB_PASSWORD || exit 1`,
		"password = args.password || `db-${name}`",
		`user = process.env.DB_USER || winter73`,
		`auth: ok || session42: closed`,
		`password is wrong or "winter" is unknown`,
		`sortKey = opts.key || "name"`,
		`token => token.id || "winter"`,
		`22:41:07 password: see a:b or "winter"`,
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}

// The key is looked up behind every operator, so a line full of them must not
// take time that grows with the square of its length.
func TestFallbackLongLineIsLinear(t *testing.T) {
	st := NewScanner(campaignConfig())
	scan := func(n int) time.Duration {
		line := "password = x" + strings.Repeat(` || "a"`, n)
		best := time.Hour
		for range 3 {
			start := time.Now()
			st.ScanAndRedact(line)
			best = min(best, time.Since(start))
		}
		return best
	}
	if small, large := scan(2_000), scan(32_000); large > 64*small {
		t.Errorf("16 times the length took %v against %v", large, small)
	}
}
