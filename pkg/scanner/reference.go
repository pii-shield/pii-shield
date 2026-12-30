package scanner

import "strings"

// referenceLen returns the length of the reference to a variable that s
// starts with, or 0. A reference names the place a secret comes from and
// holds nothing of it:
//
//	${DB_PASSWORD}                    shell, Compose, Spring
//	{{ .Values.db.password }}         Helm, Jinja
//	${{ secrets.GITHUB_TOKEN }}       GitHub Actions
//	process.env.DB_PASSWORD           Node.js
//
// Only these exact forms count. A default (${DB_PASSWORD:-hunter2}), a pipe
// or a call can carry the secret itself. The name has to read as words: a
// random run inside the braces is hidden like any other value. For a name
// without braces see isBareReference.
func (st *configState) referenceLen(s string) int {
	var name string
	n := 0
	if rest, ok := strings.CutPrefix(s, "process.env."); ok {
		// Capitals only: a password glued to the name would read as more of it.
		for n < len(rest) && (isUpperASCII(rest[n]) || isASCIIDigit(rest[n]) || rest[n] == '_') {
			n++
		}
		name, n = rest[:n], len(s)-len(rest)+n
	} else {
		body := strings.TrimPrefix(s, "$")
		opening, closing := "{{", "}}"
		if !strings.HasPrefix(body, opening) {
			if opening, closing = "{", "}"; body == s || !strings.HasPrefix(body, opening) {
				return 0
			}
		}
		end := strings.Index(body, closing)
		if end < 0 {
			return 0
		}
		name = body[len(opening):end]
		n = len(s) - len(body) + end + len(closing)
		if closing == "}}" {
			// {{- .Values.password -}} trims the space around it.
			name = strings.Trim(strings.TrimSuffix(strings.TrimPrefix(name, "-"), "-"), " ")
			name = strings.TrimPrefix(strings.TrimPrefix(name, "$"), ".")
		}
	}
	if !st.readsAsName(name, "_.") {
		return 0
	}
	return n
}

// isReference reports whether val as a whole is such a reference. A comma or a
// semicolon after it belongs to the code around it.
func (st *configState) isReference(val string) bool {
	val = strings.TrimRight(val, ",;")
	return val != "" && (st.referenceLen(val) == len(val) || st.isBareReference(val))
}

// isBareReference reports whether val is a reference without braces:
//
//	$DB_PASSWORD    shell
//	%DB_PASSWORD%   Windows
//
// Without braces $WINTER_SUN looks like a password with a symbol in front, so
// the name has to be in capitals and to say that a secret is in it.
func (st *configState) isBareReference(val string) bool {
	name, ok := strings.CutPrefix(val, "$")
	if !ok {
		if name, ok = strings.CutPrefix(val, "%"); ok {
			name, ok = strings.CutSuffix(name, "%")
		}
	}
	if !ok {
		return false
	}
	secret := false
	for part := range strings.SplitSeq(name, "_") {
		switch strings.TrimRight(part, "0123456789") {
		case "PASSWORD", "PASSWD", "PASSPHRASE", "PASS", "PWD", "SECRET", "TOKEN", "KEY", "APIKEY", "CREDENTIAL", "CREDENTIALS":
			secret = true
		}
	}
	return secret && strings.ToUpper(name) == name && st.readsAsName(name, "_")
}

// readsAsName reports whether name is made of words and abbreviations joined
// by the separators in seps, each with at most two digits after it, and its
// letters read like words. One word with digits (hunter2) is not a name.
func (st *configState) readsAsName(name, seps string) bool {
	if st.config.DisableBigramCheck || len(name) < 3 || len(name) > 128 {
		return false
	}
	single := !strings.ContainsAny(name, seps)
	var c codeNameParts
	for i := 0; i < len(name); {
		start := i
		for i < len(name) && isASCIILetter(name[i]) {
			i++
		}
		if i == start || !c.addLetters(st, name[start:i]) {
			return false
		}
		letters := i
		for i < len(name) && isASCIIDigit(name[i]) {
			i++
		}
		if i-letters > 2 || single && i > letters {
			return false
		}
		if i < len(name) {
			if strings.IndexByte(seps, name[i]) < 0 || i+1 == len(name) {
				return false
			}
			i++
		}
	}
	return c.pairs == 0 || c.sum/float64(c.pairs) > sentenceWordMinBigramAvg
}

// keyedReference looks for a reference in braces that is the whole value of a
// sensitive key, where the tokenizer has reached the '{' at i of a token that
// began at start. The braces and the spaces in them end tokens, so the value
// would arrive in pieces and lose one of them to a marker. It returns where
// the reference starts and ends.
func (st *configState) keyedReference(segment string, start, i int, state *segmentState) (from, to int, ok bool) {
	from = i
	if from > start && segment[from-1] == '$' {
		from--
	}
	if from > start {
		sep := segment[from-1]
		if sep != '=' && sep != ':' || !st.isSensitiveKey(trimQuotes(segment[start:from-1])) {
			return 0, 0, false
		}
	} else if (!state.pendingKeySensitive || !state.isInValuePos) && !state.sepAfterSensitiveKey && !state.bearerAfterKey {
		return 0, 0, false
	}
	to = from + st.referenceLen(segment[from:])
	return from, to, to > from && endsValue(segment[to:]) && !st.matchesCustomRule(segment[from:to])
}

// endsValue reports whether rest, the text after a reference, starts something
// new, so that the reference is the whole value: the end of the line, a
// delimiter, a comment, an option of a command, the operator "or" or the next
// name=value pair.
// Any other word can be more of the value (password: ${PREFIX} hunter2).
func endsValue(rest string) bool {
	if rest == "" || strings.IndexByte("\r\n,;\"')]}&", rest[0]) >= 0 {
		return true
	}
	next := strings.TrimLeft(rest, " \t")
	if next == rest {
		return false
	}
	if next == "" || strings.IndexByte("\r\n#-)]}|&\\", next[0]) >= 0 {
		return true
	}
	word, _, _ := strings.Cut(next, " ")
	return word == "or" || strings.IndexByte(word, '=') > 0
}
