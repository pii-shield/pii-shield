package scanner

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

var uuidRegex = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// referenceIsSafe is isSafe without the early exit.
func referenceIsSafe(token string) bool {
	return strings.Contains(token, "://") ||
		isIPv6(token) || isTimestamp(token) || isImage(token) ||
		isPath(token) || isFileName(token) || isGitHash(token) || isGitHashRange(token) || isMongoObjectID(token) ||
		isSSHKey(token) || isGeneratedUsername(token) || isPlainDecimal(token) ||
		isSnakeCaseWords(token) && matchSignature(token) == ""
}

// referenceIsStructured asks the steps that processTokenLogic skips for a
// token without structureBytes whether one of them would take it apart.
func referenceIsStructured(token string) bool {
	_, _, wrapped := escapedOrBacktickWrap(token)
	_, escaped := escapedJSONString(token)
	_, _, pair := splitCompactPair(token)
	return wrapped || escaped || pair || strings.Contains(token, "[HIDDEN") || isBytesLiteral(token) ||
		strings.Contains(token, "://") || hasQueryShape(token) || hasTelegramShape(token) ||
		isISO8601Timestamp(trimQuotes(token)) || pythonLogPrefixEnd(token) > 0 ||
		strings.ContainsAny(token, ":=") || strings.Contains(token, fullWidthColon) || trimQuotes(token) != token
}

func TestTokenFactsMatchReference(t *testing.T) {
	st := buildConfigState(campaignConfig())
	tokens := []string{
		"a", "user_ab12", "user_zz", "docker.io/x", "1732000000", "2026-12-25", "-0.5", "6.39426e-05",
		"ssh-rsa", "/tmp", "/var/log", "./x", `C:\x`, `\\srv\x`, `a\b\c`, "::1", "fe80::1", "report.csv",
		"abc1234..def5678", strings.Repeat("a1", 20), strings.Repeat("a1", 12), "not_found", "sk_live_abcdefghijklmnop",
		`"a":"b"`, `'x'`, "`t`", `\'x\'`, `"{\"a\":1}"`, "b'x'", "INFO:auth:User", "/a?b=c", "a?b", "密码：x", "é", "x[HIDDEN:1]",
		"2026-09-27T14:15:31.478Z", "12345:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", strings.Repeat("ab", 200),
		"AAAAB3NzaC1yc2EAAAADAQABAAABAQ", "QuorumCnxManager", "Http2FrameCodec", "gpt-4o-mini",
	}
	rng := rand.New(rand.NewSource(20261225))
	for _, alphabet := range []string{
		"abcdef0123456789", "abcdef0123456789-", "ABCDEFabcdef0123456789", "abcxyzABCXYZ019", "ab_c", "a1._-/:",
		"ab:='\"`?[\\ &1", "éя密a1_.", "0123456789.eE+-",
	} {
		runes := []rune(alphabet)
		for i := 0; i < 20000; i++ {
			b := make([]rune, 1+rng.Intn(45))
			for j := range b {
				b[j] = runes[rng.Intn(len(runes))]
			}
			tokens = append(tokens, string(b))
		}
	}
	for i := 0; i < 5000; i++ {
		b := []byte("01234567-89ab-cdef-0123-456789ABCDEF")
		if i%2 == 0 {
			b[rng.Intn(len(b))] = "gG-0 _"[rng.Intn(6)]
		}
		tokens = append(tokens, string(b))
	}
	for _, tok := range tokens {
		set := byteSetOf(tok)
		if set.nonASCII != hasNonASCII(tok) {
			t.Fatalf("nonASCII(%q) = %v", tok, set.nonASCII)
		}
		if !set.nonASCII {
			if got, want := calculateShannon(tok), referenceShannon(tok); got != want {
				t.Fatalf("calculateShannon(%q) = %v, want %v", tok, got, want)
			}
		}
		if got, want := isSafe(tok), referenceIsSafe(tok); got != want {
			t.Fatalf("isSafe(%q) = %v, want %v", tok, got, want)
		}
		if got, want := isUUID(tok), uuidRegex.MatchString(tok); got != want {
			t.Fatalf("isUUID(%q) = %v, want %v", tok, got, want)
		}
		for _, want := range []byteSet{structureBytes, safeShapeBytes, digitBytes} {
			if got := want.in(tok); got != (set.has(want) || set.nonASCII && want.nonASCII) {
				t.Fatalf("%+v.in(%q) = %v", want, tok, got)
			}
		}
		if !structureBytes.in(tok) && referenceIsStructured(tok) {
			t.Fatalf("%q has structure but none of structureBytes", tok)
		}
		if !set.has(compoundBytes) && st.isWordCompound(tok) || !set.has(digitBytes) && st.isCamelDigitCompound(tok) {
			t.Fatalf("%q is a compound without its bytes", tok)
		}
	}
}
