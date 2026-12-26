package scanner

import (
	"strings"
	"testing"
	"time"
)

const (
	keyLine1 = "MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBANNVDgaquct28dr5"
	keyLine2 = "ZmTaO3coihOLBx0aDJ4l36AoJcd7x3HNTV/zUkV4j4N/cuWUD0IMqMfp+zYLg1X7"
	keyLine3 = "ZrLXDM7u6vyRSMc="
)

// A key on one line is one token with its framing and its line breaks, and
// its score left it in the clear in both modes.
func TestPrivateKeyOnOneLineHidden(t *testing.T) {
	pem := func(kind, br string) string {
		return strings.Join([]string{"-----BEGIN " + kind + "-----", keyLine1, keyLine2, keyLine3, "-----END " + kind + "-----"}, br)
	}
	url := strings.NewReplacer(" ", "%20", "\n", "%0A", "+", "%2B", "/", "%2F", "=", "%3D").Replace(pem("PRIVATE KEY", "\n"))
	lines := map[string]string{
		"log":        `loaded ` + pem("PRIVATE KEY", `\n`) + ` started`,
		"json":       `{"pem":"` + pem("RSA PRIVATE KEY", `\n`) + `\n","msg":"started"}`,
		"nested":     `{"m":"{\"pem\":\"` + pem("EC PRIVATE KEY", `\\n`) + `\"}","msg":"started"}`,
		"crlf":       `{"pem":"` + pem("PRIVATE KEY", `\r\n`) + `","msg":"started"}`,
		"openssh":    `pem=` + pem("OPENSSH PRIVATE KEY", `\n`) + ` started`,
		"pgp":        `pem="` + pem("PGP PRIVATE KEY BLOCK", `\n`) + `" started`,
		"bytes":      `b'` + pem("PRIVATE KEY", `\n`) + `' started`,
		"blanks":     `pem ` + pem("PRIVATE KEY", ` `) + ` started`,
		"url":        `pem=` + url + ` started`,
		"form":       `pem=` + strings.ReplaceAll(url, "%20", "+") + ` started`,
		"two keys":   pem("PRIVATE KEY", `\n`) + ` and ` + pem("RSA PRIVATE KEY", `\n`) + ` started`,
		"cut":        `{"msg":"started","pem":"-----BEGIN PRIVATE KEY-----\n` + keyLine1 + `\n` + keyLine2[:40] + `"}`,
		"encrypted":  `pem="-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,A1B2\n\n` + keyLine1 + `\n-----END RSA PRIVATE KEY-----" started`,
		"named pair": `{"name":"tls.key","value":"` + pem("PRIVATE KEY", `\n`) + `","msg":"started"}`,
	}
	for _, rulesOnly := range []bool{false, true} {
		st := rulesOnlyState(func(c *Config) { c.DisableEntropy = rulesOnly })
		for name, line := range lines {
			got := st.ScanAndRedact(line)
			for _, part := range []string{keyLine1[2:14], keyLine1[40:52], keyLine2[:12], keyLine2[50:60], keyLine3[:10]} {
				if strings.Contains(got, part) {
					t.Errorf("rules only %v, %s: %q is left:\n%s", rulesOnly, name, part, got)
				}
			}
			if !strings.Contains(got, "started") {
				t.Errorf("rules only %v, %s: the text around the key changed:\n%s", rulesOnly, name, got)
			}
			if again := st.ScanAndRedact(got); again != got {
				t.Errorf("rules only %v, %s: a second scan changed\n%s\nto\n%s", rulesOnly, name, got, again)
			}
		}
		for _, line := range []string{
			`-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----`,
			`{"pem":"-----BEGIN PRIVATE KEY-----\nREDACTED\n-----END PRIVATE KEY-----"}`,
			"no -----BEGIN PRIVATE KEY----- line in /etc/ssl/private/tls.key",
		} {
			if got := st.ScanAndRedact(line); got != line {
				t.Errorf("rules only %v: %q holds no key, got %q", rulesOnly, line, got)
			}
		}
	}
}

// The search for the END marker must not run over the rest of the line for
// every BEGIN marker on it.
func TestPrivateKeyMarkersBounded(t *testing.T) {
	st := rulesOnlyState(nil)
	line := strings.Repeat("-----BEGIN PRIVATE KEY----- ", 70000)
	// Measured against the search for the markers alone, so a slow machine or
	// the race detector slows down both sides.
	begin := time.Now()
	keyBeginRe.FindAllStringIndex(line, -1)
	markers := time.Since(begin)
	begin = time.Now()
	st.hidePrivateKeys(line)
	if d := time.Since(begin); d > 6*markers {
		t.Errorf("%d bytes of BEGIN markers took %v, finding them takes %v", len(line), d, markers)
	}
}
