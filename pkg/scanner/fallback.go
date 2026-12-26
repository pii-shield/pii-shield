package scanner

import "strings"

// noteAssignment remembers the key that an expression is assigned to, so that
// a literal further on can be tied to it (see isFallbackValue). tok holds a
// ':' or a '='.
func (state *segmentState) noteAssignment(tok, before string) {
	switch tok {
	case "=", ":=":
		// password: str = ...: the key stands before the type.
		if !state.assignedByEqual && state.assignedKey != "" && isTypeName(before) {
			state.assignedByEqual = true
			return
		}
		state.assignedKey, state.assignedByEqual = before, true
		return
	case "||=", "??=":
		state.assignedKey, state.assignedByEqual = before, true
		return
	case ":":
		state.assignedKey, state.assignedByEqual = before, state.lastTokenQuoted
		return
	}
	if tok[0] == '"' || tok[0] == '\'' {
		// "password":, and not a quoted text with a colon in it.
		if end := strings.IndexByte(tok[1:], tok[0]) + 1; end > 1 && strings.HasPrefix(tok[end+1:], ":") {
			state.assignedKey, state.assignedByEqual = tok[1:end], true
		}
		return
	}
	// A comparison (==, !=) and an operator (?:, ||=) assign to no new key.
	if i := strings.IndexAny(tok, ":="); i > 0 && (isASCIILetter(tok[i-1]) || isASCIIDigit(tok[i-1]) || strings.IndexByte(`_"'`, tok[i-1]) >= 0) {
		state.assignedKey, state.assignedByEqual = tok[:i], tok[i] == '='
	}
}

func isTypeName(s string) bool {
	switch s {
	case "str", "string", "String", "bytes", "None", "undefined", "null":
		return true
	}
	return false
}

// isFallbackValue reports whether tok is the text that a program uses when the
// secret is not set:
//
//	password: process.env.DB_PASSWORD || "winter73"
//	password = os.getenv("DB_PASSWORD") or "winter73"
//	password ||= "winter73"
//
// The key has spent its force on the first operand. before is the token in
// front of tok. The word "or" also joins two things in prose (password: "plain"
// or "hashed"), so it counts only after '=' or a quoted key.
func (st *configState) isFallbackValue(state *segmentState, before, tok string) bool {
	if state.assignedKey == "" {
		return false
	}
	tok = strings.TrimLeft(tok, `\`)
	if tok == "" || tok[0] != '"' && tok[0] != '\'' {
		return false
	}
	switch before {
	case "||", "??":
	case "?": // ?: in PHP and Kotlin; the colon makes the next token a value
		if !state.isInValuePos {
			return false
		}
	case "or":
		if !state.assignedByEqual {
			return false
		}
	default:
		return false
	}
	val := strings.Trim(tok, `\"'`)
	return classOf(val).has(hasUpper|hasLower|hasDigit|hasWide) && !valueLiterals[strings.ToLower(val)] &&
		st.isSensitiveKey(state.assignedKey) && !st.isPlainUnderFieldKey(state.assignedKey, val)
}
