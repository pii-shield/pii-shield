package scanner

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// slowCardRuns is what nextCardRun finds in line, one digit at a time.
func slowCardRuns(line string) (runs [][2]int) {
	digits, start, last := 0, 0, -1
	flush := func() {
		if digits >= minCardDigits {
			runs = append(runs, [2]int{start, last})
		}
	}
	for i := 0; i < len(line); i++ {
		if !isASCIIDigit(line[i]) {
			continue
		}
		if last >= 0 && digitsConnected(line, last, i) {
			digits++
		} else {
			flush()
			digits, start = 1, i
		}
		last = i
	}
	flush()
	return runs
}

func TestNextCardRunFindsEveryRun(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	found, several := 0, 0
	for n := 0; n < 300000; n++ {
		b := make([]byte, rng.Intn(80))
		digits := 6 + rng.Intn(5) // of 10
		for i := range b {
			if rng.Intn(10) < digits {
				b[i] = byte('0' + rng.Intn(10))
			} else {
				b[i] = " -x."[rng.Intn(4)]
			}
		}
		line := string(b)
		var got [][2]int
		for from := 0; ; {
			start, end, ok := nextCardRun(line, from)
			if !ok {
				break
			}
			got = append(got, [2]int{start, end})
			from = end + 1
		}
		want := slowCardRuns(line)
		if !slices.Equal(got, want) {
			t.Fatalf("runs of %q: %v, want %v", line, got, want)
		}
		if len(want) > 0 {
			found++
		}
		if len(want) > 1 {
			several++
		}
	}
	if found < 10000 || several < 1000 {
		t.Fatalf("%d lines with a run, %d with several: the test proves little", found, several)
	}
}

// TestCanFollowKeyMissesNoKey: the look at two bytes only saves the walk back,
// so it may not say no where phoneKeyBefore finds a key.
func TestCanFollowKeyMissesNoKey(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	keys := 0
	for n := 0; n < 300000; n++ {
		b := []byte("otp")
		for i := rng.Intn(6); i > 0; i-- {
			b = append(b, " :=\"'(x"[rng.Intn(7)])
		}
		line := string(b) + "123456"
		for i := 0; i < len(line); i++ {
			if phoneKeyBefore(line, i) == "" {
				continue
			}
			keys++
			if !canFollowKey(line, i) {
				t.Fatalf("canFollowKey(%q, %d) = false", line, i)
			}
		}
	}
	if keys < 10000 {
		t.Fatalf("only %d keys, the test proves little", keys)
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
