package scanner

import (
	"math/rand"
	"strings"
	"testing"
)

const (
	testDigest = "eaaa7b11777babe28e6133a8b19ff71cea687e0d7f05158dee95a71f76ce3d00"
	testCommit = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"
)

func TestPublicValueNotRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		"pulled nginx@sha256:" + testDigest + ", ok",
		"sha256: " + testDigest,
		"digest=sha256:" + testDigest,
		"sha384:" + testDigest + testDigest[:32],
		"sha512:" + testDigest + testDigest,
		`{"digest":"sha256:` + testDigest + `"}`,
		`"image": "nginx@sha256:` + testDigest + `",`,
		"uses: actions/checkout@" + testCommit,
		"segfault at 0x7f9d6a9cc340, ip 0x80039B7",
		"ERROR at 0x7f9d6a9cc340", // a context word lowers the threshold
		"saved 1514044560000##7214##549659##8661##16256##33306763",
		"{ HID_USB_DEVICE(USB_VENDOR_ID_IBM, USB_DEVICE_ID_IBM_SCROLLPOINT_800DPI_OPTICAL) },",
		"curl $GITHUB_URL",
		"INFO 4 --- [main] o.s.b.f.s.DefaultListableBeanFactory : Overriding bean definition",
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}

func TestPublicValueLookalikeStillRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, tc := range []struct{ line, secret string }{
		// the same hex with no key, another key or another length
		{"event " + testDigest + " done", testDigest},
		{"md5: " + testDigest, testDigest},
		{"sha256:" + testDigest + "ab", testDigest},
		{"sha512:" + testDigest, testDigest},
		{"sha256:" + strings.Repeat("xK9mQ2vL", 8), "xK9mQ2vL"},
		// a sensitive key wins
		{"password=sha256:" + testDigest, testDigest},
		{`{"password":"sha256:` + testDigest + `"}`, testDigest},
		{"password_sha256: " + testDigest, testDigest},
		{"password_sha256:" + testDigest, testDigest},
		{"token: acme/app@" + testCommit, testCommit},
		{"password 0x7f9d6a9cc340", "7f9d6a9cc340"},
		{"password=1514044560000##7214##549659", "7214##549659"},
		{"password=USB_DEVICE_ID_IBM_SCROLLPOINT_800DPI_OPTICAL", "SCROLLPOINT"},
		{"password: o.s.b.f.s.DefaultListableBeanFactory", "Listable"},
		// what stands before the commit is no repository
		{"event xK9mQ2vLpT@" + testCommit + " done", testCommit},
		{"event /xK9mQ2vLpT@" + testCommit + " done", testCommit},
		{"event a/xK9+mQ2vLpT@" + testCommit + " done", testCommit},
		// longer than an address: a session id, a private key
		{"event 0x14f05578bd80013 done", "14f05578bd80013"},
		{"event 0x" + testDigest + " done", testDigest},
		// ## between something else than numbers
		{"event 1514044560000##xK9mQ2vLpT##549659 done", "xK9mQ2vLpT"},
		// capitals that are no words, or fewer words than parts with digits
		{"event A7K2_9XQ4_MZ81_K2PQ done", "A7K2_9XQ4"},
		{"event XKQZ_VJWQ_ZXQJ_K7QX done", "XKQZ_VJWQ"},
		{"event DEVICE_9XQ4T7_K2PQ81 done", "9XQ4T7"},
		{"event DEVICE_VENDOR_NUMBER_9XQ4T7R2 done", "9XQ4T7R2"},
		{"event DEVICE_VENDOR_NUMBER_Q9XQZT7KWMRT done", "Q9XQZT7KWMRT"},
		{"event DEVICE_VENDOR_NUMBER_K_9XQ4T7R2 done", "9XQ4T7R2"},
		{"event DEVICE_VENDOR_NUMBER_xK9mQ2vLpT done", "xK9mQ2vLpT"},
		{"event $DB_PASSWORD_X2APIC_DEVICE done", "X2APIC"},
		// a random run after the letters of a package
		{"event o.s.b.xK9mQ2vLpT7wR4nZ done", "xK9mQ2vLpT7wR4nZ"},
	} {
		if out := st.ScanAndRedact(tc.line); strings.Contains(out, tc.secret) {
			t.Errorf("kept %q: %s", tc.secret, out)
		}
	}
}

// TestContentDigestCustomRuleWins: a user who hides digests with a rule of
// their own keeps them hidden.
func TestContentDigestCustomRuleWins(t *testing.T) {
	cfg := campaignConfig()
	if err := cfg.ApplyCustomRegexes([]CustomRegexConfig{{Pattern: `^[0-9a-f]{64}$`, Name: "DIGEST"}}); err != nil {
		t.Fatal(err)
	}
	st := NewScanner(cfg)
	for _, line := range []string{"sha256:" + testDigest, "sha256: " + testDigest} {
		if out := st.ScanAndRedact(line); strings.Contains(out, testDigest) {
			t.Errorf("kept: %s", out)
		}
	}
}

// TestConstantNameRandomTokens: the rule lets through at most 1 in 1 000
// random codes written like a constant.
func TestConstantNameRandomTokens(t *testing.T) {
	st := NewScanner(campaignConfig())
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	r := rand.New(rand.NewSource(1))
	for _, chars := range []int{26, 36} { // capitals alone, capitals and digits
		kept := 0
		const n = 20000
		for range n {
			parts := make([]string, 3+r.Intn(3))
			for i := range parts {
				b := make([]byte, 4+r.Intn(4))
				for j := range b {
					b[j] = alphabet[r.Intn(chars)]
				}
				parts[i] = string(b)
			}
			if s, ok := st.constantComplexity(strings.Join(parts, "_")); ok && s <= st.config.EntropyThreshold {
				kept++
			}
		}
		if kept > n/1000 {
			t.Errorf("%d of %d random codes over %d characters pass as constants", kept, n, chars)
		}
	}
}
