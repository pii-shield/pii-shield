package scanner

import "strings"

// isMachineValue reports whether token is a number that a program printed in
// a form of its own:
//
//	0x7f9d6a9cc340                       a memory address, at most 48 bits
//	1514044560000##7214##549659##8661    counters joined by ##
//
// The caller asks only about a token that is not under a sensitive key. A
// longer 0x value stays hidden: session ids and private keys look like that.
func isMachineValue(token string) bool {
	token = strings.TrimRight(token, ".,;:")
	if hex, ok := strings.CutPrefix(token, "0x"); ok {
		return len(hex) <= 12 && isHexString(hex)
	}
	if !strings.Contains(token, "##") {
		return false
	}
	fields := 0
	for field := range strings.SplitSeq(token, "##") {
		if field == "" || len(field) > 13 || !isDigits(field) {
			return false
		}
		fields++
	}
	return fields >= 3
}

// isContentDigest reports whether tok is the digest of a public object: the
// value after a key that ends in the name of a hash function and has exactly
// the length of its output (nginx@sha256:<64 hex>), or a name pinned to a full
// commit hash (actions/checkout@<40 hex>). The same hex under another key
// stays hidden, since a secret looks the same.
func isContentDigest(tok, afterKey string) bool {
	// This runs on every token, and the shortest form is a name, @ and 40 hex.
	if len(tok) < 42 {
		return false
	}
	val := strings.TrimRight(tok, `,;"'`)
	if name, commit, ok := strings.Cut(val, "@"); ok {
		return isGitHash(commit) && isRepositoryName(name)
	}
	algorithm := afterKey[strings.LastIndexAny(afterKey, `@="'`)+1:]
	size := 0
	switch strings.ToLower(algorithm) {
	case "sha256":
		size = 64
	case "sha384":
		size = 96
	case "sha512":
		size = 128
	}
	return size > 0 && len(val) == size && isHexString(val)
}

// isRepositoryName reports whether s is an owner and a name (actions/checkout),
// possibly with a path after them.
func isRepositoryName(s string) bool {
	if slash := strings.IndexByte(s, '/'); slash < 1 || slash == len(s)-1 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIILetter(s[i]) && !isASCIIDigit(s[i]) && strings.IndexByte("-_./", s[i]) < 0 {
			return false
		}
	}
	return true
}

// constantComplexity scores the name of a constant or of an environment
// variable as its most complex word, and reports whether token is one:
//
//	KVM_CAP_X2APIC_API, USB_DEVICE_ID_IBM_SCROLLPOINT_800DPI_OPTICAL, $GITHUB_URL
//
// isWordCompound rejects a part with a digit between letters (X2APIC). Here
// such a part is allowed next to three words or more that outnumber the parts
// with digits, so a generated code in capitals (A7K2_9XQ4_MZ81) stays hidden. Capitals alone are
// left to isWordCompound: about 3% of random groups of letters pass the
// letter-pair test. The conditions of codeNameComplexity hold for the caller
// and for a name of a secret.
func (st *configState) constantComplexity(token string) (float64, bool) {
	name := strings.TrimPrefix(token, "$")
	if st.config.DisableBigramCheck || len(name) > 128 || !strings.Contains(name, "_") {
		return 0, false
	}
	words, mixed, long := 0, 0, false
	sum, pairs := 0.0, 0
	for part := range strings.SplitSeq(name, "_") {
		digitRuns, inDigits := 0, false
		for i := 0; i < len(part); i++ {
			digit := isASCIIDigit(part[i])
			if !digit && !isUpperASCII(part[i]) {
				return 0, false
			}
			if digit && !inDigits {
				digitRuns++
			}
			inDigits = digit
		}
		if digitRuns > 0 {
			if digitRuns > 1 || len(part) > 8 {
				return 0, false
			}
			mixed++
			continue
		}
		if len(part) < 2 {
			return 0, false
		}
		words++
		long = long || len(part) >= 4
		for i := 1; i < len(part); i++ {
			sum += st.letterBigram(part[i-1], part[i])
			pairs++
		}
	}
	if !long || words < 2 || words <= mixed ||
		name == token && (mixed == 0 || words < 3) ||
		sum/float64(pairs) <= sentenceWordMinBigramAvg || st.namesSecret(name) {
		return 0, false
	}
	best := 0.0
	for part := range strings.SplitSeq(name, "_") {
		if !byteSetOf(part).has(digitBytes) {
			best = max(best, st.calculateRawComplexity(part))
		}
	}
	return best, true
}

// abbreviatedPackage returns the class name after a package that a logger
// shortened to first letters (o.s.b.f.s.DefaultListableBeanFactory), or "".
// The letters say nothing, so the name is scored without them.
func abbreviatedPackage(token string) string {
	i := 0
	for i+2 < len(token) && isLowerASCII(token[i]) && token[i+1] == '.' {
		i += 2
	}
	if i < 4 {
		return ""
	}
	return token[i:]
}

// printedNameComplexity scores a token that is over the threshold as a name
// that a program printed, if it is one. See codeNameComplexity for what the
// caller has to rule out first.
func (st *configState) printedNameComplexity(token string) (float64, bool) {
	if s, ok := st.codeNameComplexity(token); ok {
		return s, true
	}
	if s, ok := st.constantComplexity(token); ok {
		return s, true
	}
	if class := abbreviatedPackage(token); class != "" {
		return st.calculateComplexity(class), true
	}
	return 0, false
}
