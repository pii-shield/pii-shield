package scanner

import (
	"math/rand"
	"strings"
	"testing"
)

// slowCardRun is hasCardRun without the jumps.
func slowCardRun(line string) bool {
	digits, last := 0, -1
	for i := 0; i < len(line); i++ {
		if !isASCIIDigit(line[i]) {
			continue
		}
		if last >= 0 && digitsConnected(line, last, i) {
			digits++
		} else {
			digits = 1
		}
		if digits >= minCardDigits {
			return true
		}
		last = i
	}
	return false
}

func TestHasCardRunFindsEveryRun(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	found := 0
	for n := 0; n < 300000; n++ {
		b := make([]byte, rng.Intn(60))
		digits := 6 + rng.Intn(5) // of 10
		for i := range b {
			if rng.Intn(10) < digits {
				b[i] = byte('0' + rng.Intn(10))
			} else {
				b[i] = " -x."[rng.Intn(4)]
			}
		}
		line := string(b)
		want := slowCardRun(line)
		if got := hasCardRun(line); got != want {
			t.Fatalf("hasCardRun(%q) = %v, want %v", line, got, want)
		}
		if want {
			found++
		}
	}
	if found < 10000 {
		t.Fatalf("only %d lines had a run, the test proves little", found)
	}
}

// TestEndsLikeNumberKeyMissesNoKey: the check on the last two letters only
// saves work, so no key that names a number may fail it.
func TestEndsLikeNumberKeyMissesNoKey(t *testing.T) {
	last := []string{"id", "number", "no", "num", "nr", "contact", "identity", "security", "record", "code", "date", "birth", "status"}
	for _, words := range []map[string]bool{phoneKeyWords, idDocumentWords, sessionKeyWords, otpKeyWords, dobKeyWords} {
		for w := range words {
			last = append(last, w)
		}
	}
	first := []string{"", "wa", "social", "session", "date_of", "birth", "one_time", "phone", "id", "medical_record", "contact"}
	for w := range otpCodeWords {
		first = append(first, w)
	}
	for w := range idOwnerWords {
		first = append(first, w)
	}
	keys := 0
	for _, f := range first {
		for _, l := range last {
			for _, key := range []string{f + "_" + l, f + "-" + strings.ToUpper(l), f + strings.ToUpper(l[:1]) + l[1:], f + "." + l + "_"} {
				if isPhoneKey(key) || isIDKey(key) || isSessionKey(key) || isOTPKey(key) || isDOBKey(key) {
					keys++
					if !endsLikeNumberKey(key) {
						t.Errorf("endsLikeNumberKey(%q) = false", key)
					}
				}
			}
		}
	}
	if keys < 500 {
		t.Fatalf("only %d keys name a number, the test proves little", keys)
	}
}
