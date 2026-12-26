package scanner

import "strings"

// maxPlainToken is the length of the longest token the fast path looks at.
// Longer ones are rare and more likely to be a secret.
const maxPlainToken = 24

// plainTokensAllowed reports whether passPlainToken may be used under cfg.
// Under a user's own rules, or a threshold that learns from the log, a plain
// token can be hidden for reasons that the fast path does not know.
func plainTokensAllowed(cfg *Config, hasKeyPatterns bool) bool {
	return !hasKeyPatterns && !cfg.DisableBigramCheck && !cfg.AdaptiveThreshold &&
		cfg.CombinedCustomRegex == nil && len(cfg.CustomRegexes) == 0
}

// passPlainToken writes token and reports true when it is a plain word
// (block, Received) or a plain number, date or time (6952, 2015-10-18,
// 17:41:44) that processAndAppend would write unchanged. About three of four
// tokens in a system log are, and the full path runs some thirty checks on
// each. It changes the speed only: TestPlainTokenMatchesFullPath compares the
// two paths. Anything unclear is left to the full path.
func (st *configState) passPlainToken(token string, sb *strings.Builder, state *segmentState, depth int) bool {
	if !st.plainTokens || token == "" || len(token) > maxPlainToken || state.expectsValue() {
		return false
	}
	if isASCIILetter(token[0]) {
		if !st.isPlainWord(token) {
			return false
		}
	} else if !st.isPlainNumber(token, depth) {
		return false
	}
	sb.WriteString(token)
	// What processAndAppend leaves behind after such a token.
	state.prevClean = token
	state.pendingPairKey = ""
	state.pendingHashKey = false
	state.afterMarker = false
	state.bracketAfterContext = false
	state.isInValuePos = false
	state.lastTokenQuoted = false
	return true
}

// expectsValue reports whether the tokens before this one make it a possible
// secret whatever it looks like: a sensitive key, a context word such as
// Error, an auth scheme.
func (state *segmentState) expectsValue() bool {
	return state.pendingKeySensitive || state.pendingContextSensitive || state.pendingGenericKey ||
		state.pendingBearer || state.bearerAfterKey || state.pendingBasic || state.pendingScheme ||
		state.sepAfterSensitiveKey || state.pendingSessionKey || state.pendingAfterCopula ||
		state.prevStrongSecretWord
}

// isPlainWord reports whether token is a lowercase or Capitalised word that
// scores under the threshold and says nothing about the token after it. Such
// a word is never a compound or a camelCase name, so its score is the raw one.
func (st *configState) isPlainWord(token string) bool {
	for i := 1; i < len(token); i++ {
		if !isLowerASCII(token[i]) {
			return false
		}
	}
	if st.isSensitiveKey(token) || !st.scoresAsPlain(token) {
		return false
	}
	var buf [maxPlainToken]byte
	lower := buf[:copy(buf[:], token)]
	lower[0] = lowerASCIIByte(token[0])
	return !ContextKeywords[string(lower)] && string(lower) != "bearer"
}

// isPlainNumber reports whether token is made of digits and . - / only, or
// is a time of day, and scores under the threshold. The value after each
// colon is a token of its own on the full path, so with a colon every part
// has to be too short to be scored.
func (st *configState) isPlainNumber(token string, depth int) bool {
	part, colon := 0, false
	for i := 0; i < len(token); i++ {
		switch c := token[i]; {
		case isASCIIDigit(c), c == '.', c == '-', c == '/':
			part++
		case c == ':' && i > 0 && i < len(token)-1 && part < st.config.MinSecretLength:
			part = 0
			colon = true
		default:
			return false
		}
	}
	// A list of the user's own can hold a number.
	if found, _ := st.keyMatcher.find(token); found {
		return false
	}
	if colon {
		return part < st.config.MinSecretLength && depth+len(token) <= maxTokenRecursionDepth
	}
	return st.scoresAsPlain(token)
}

// scoresAsPlain reports whether a token without words to split is too short
// to be scored or scores under the threshold.
func (st *configState) scoresAsPlain(token string) bool {
	return st.config.DisableEntropy || len(token) < st.config.MinSecretLength ||
		st.calculateRawComplexity(token) <= st.config.EntropyThreshold*st.config.ConfidenceThreshold
}
