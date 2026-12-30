package scanner

import "strings"

// isFallbackValue reports whether token, which starts at state.at, is the text
// that a program uses when the secret is not set:
//
//	password: process.env.DB_PASSWORD || "winter73"
//	password = os.getenv("DB_PASSWORD") or "winter73"
//	password ||= "winter73"
//	password: process.env.DB_PASSWORD || winter73
//
// The key has spent its force on the first operand. before is the token in
// front. Few tokens follow such an operator, so the key is looked up only here
// (see assignedKey) and the rest of a log pays nothing for the rule.
//
// The word "or" also joins two things in prose (password: "plain" or
// "hashed"), so it counts only after '=', a quoted key or an operand that is
// code.
func (st *configState) isFallbackValue(state *segmentState, before, token string) bool {
	word := false
	switch before {
	case "||", "??":
	case "?": // ?: in PHP and Kotlin; the colon makes the next token a value
		if !state.isInValuePos {
			return false
		}
	case "or":
		word = true
	default:
		return false
	}
	tok := strings.TrimLeft(token, `\`)
	if tok == "" {
		return false
	}
	val := strings.Trim(tok, "\\\"'`")
	switch tok[0] {
	case '"', '\'':
	case '`':
		if strings.HasSuffix(val, "$") {
			return false // `db-${name}`: the brace ends the token
		}
	default:
		if after, ok := strings.CutPrefix(state.segment[state.at:], token); ok && after != "" && (after[0] == '(' || after[0] == '[') {
			return false // a call
		}
		if !st.isBareSecret(val) {
			return false
		}
	}
	if !classOf(val).has(hasUpper|hasLower|hasDigit|hasWide) || valueLiterals[strings.ToLower(val)] {
		return false
	}
	key, operand, certain := assignedKey(state.segment[:state.at])
	return key != "" && (!word || certain || st.startsWithCode(operand)) &&
		st.isSensitiveKey(key) && !st.isPlainUnderFieldKey(key, val)
}

// maxExpression is how far back assignedKey looks. It keeps a line with many
// operators linear.
const maxExpression = 256

// assignedKey returns the key that the expression at the end of text is
// assigned to, and the text between the two. It walks back over quoted text,
// brackets and comparisons to the nearest assignment. certain is true for an
// assignment that prose does not have: '=' or a quoted key.
func assignedKey(text string) (key, operand string, certain bool) {
	if len(text) > maxExpression {
		text = text[len(text)-maxExpression:]
	}
	depth := 0
	for i := len(text) - 1; i > 0; i-- {
		c, prev := text[i], text[i-1]
		switch c {
		case '"', '\'':
			// An apostrophe inside a word closes nothing.
			if c == '\'' && i+1 < len(text) && isASCIILetter(text[i+1]) {
				continue
			}
			if open := strings.LastIndexByte(text[:i], c); open >= 0 {
				i = open
			}
			continue
		case ')', ']', '}':
			depth++
			continue
		case '(', '[', '{':
			depth = max(depth-1, 0)
			continue
		}
		if depth > 0 {
			continue
		}
		switch c {
		case ',', ';', '\n':
			return "", "", false
		case '=':
			if strings.IndexByte("=!<>", prev) >= 0 { // a comparison
				for i > 0 && strings.IndexByte("=!<>", text[i-1]) >= 0 {
					i--
				}
				continue
			}
			arrow := i+1 < len(text) && text[i+1] == '>'
			name, quoted := lastName(strings.TrimRight(text[:i], "|?+:"))
			if arrow && !quoted {
				continue // a function: token => token.id || "none"
			}
			if name != "" && !isTypeName(name) {
				return name, "", true
			}
			certain = true // password: str = ...: the key stands before the type
		case ':':
			next := byte(0)
			if i+1 < len(text) {
				next = text[i+1]
			}
			if prev == ':' || prev == '?' || next == ':' || next == '=' || next == '/' || isASCIIDigit(prev) && isASCIIDigit(next) {
				continue // ::, ?:, a URL, a time of day
			}
			name, quoted := lastName(text[:i])
			return name, text[i+1:], certain || quoted
		}
	}
	return "", "", false
}

// lastName returns the name that s ends with: password, "password",
// config["password"] or this.password.
func lastName(s string) (name string, quoted bool) {
	s = strings.TrimRight(s, " \t")
	if body, ok := strings.CutSuffix(s, "]"); ok && (strings.HasSuffix(body, `"`) || strings.HasSuffix(body, "'")) {
		s = body
	}
	if s == "" {
		return "", false
	}
	if q := s[len(s)-1]; q == '"' || q == '\'' {
		s = strings.TrimSuffix(s[:len(s)-1], `\`)
		return s[strings.LastIndexByte(s, q)+1:], true
	}
	i := len(s)
	for i > 0 && (byteClasses[s[i-1]].has(hasUpper|hasLower|hasDigit|hasWide) || strings.IndexByte("_-.$", s[i-1]) >= 0) {
		i--
	}
	return s[i:], false
}

func isTypeName(s string) bool {
	switch s {
	case "str", "string", "String", "bytes", "None", "undefined", "null":
		return true
	}
	return false
}

// startsWithCode reports whether the operand after an unquoted key and a colon
// is code: a call or an index (os.getenv("X"), env["X"]), a field
// (settings.password) or a reference (${DB_PASSWORD}).
func (st *configState) startsWithCode(operand string) bool {
	operand = strings.TrimLeft(operand, " \t")
	n, dots := 0, 0
	for n < len(operand) && (isASCIILetter(operand[n]) || operand[n] == '_' || n > 0 && isASCIIDigit(operand[n]) ||
		n > 0 && operand[n] == '.' && n+1 < len(operand) && isASCIILetter(operand[n+1])) {
		if operand[n] == '.' {
			dots++
		}
		n++
	}
	if n > 0 && n < len(operand) && (operand[n] == '(' || operand[n] == '[' || operand[n] == ' ' && dots > 0) {
		return true
	}
	word, _, _ := strings.Cut(operand, " ")
	return st.referenceLen(operand) > 0 || st.isBareReference(word)
}

// isBareSecret reports whether val, an operand without quotes, is more likely
// a secret than code. Most such operands are names (fallback, cfg.password),
// so a plain word is kept, and so is a name with a digit in it that reads as
// several words or says that it holds a secret (password2). What is left has a
// digit or a symbol, as a password does (winter73).
func (st *configState) isBareSecret(val string) bool {
	val = strings.TrimRight(val, ",;")
	name := strings.ReplaceAll(strings.TrimLeft(val, "!$"), "?.", ".") // parsed.hosted?.name
	if len(val) < st.config.MinSecretLength || len(val) > maxBareSecret || !looksLikeSecretWord(name) ||
		val[0] == '/' || val[0] == '.' || val[len(val)-1] == ':' {
		return false
	}
	// A pair or a URL is taken apart on its own.
	if strings.IndexByte(strings.TrimRight(val, "="), '=') >= 0 || strings.Contains(val, "://") {
		return false
	}
	if isPlainName(name) && st.namesSecret(name) {
		return false
	}
	return !st.readsAsName(name, "_.")
}

// maxBareSecret is the length of the longest operand isBareSecret looks at. A
// longer run is hidden by its score.
const maxBareSecret = 128

// isPlainName reports whether s is a name with at most two digits, all at its
// end: password2.
func isPlainName(s string) bool {
	letters := strings.TrimRight(s, "0123456789")
	return len(s)-len(letters) <= 2 && isAllLetters(strings.ReplaceAll(letters, "_", ""))
}
