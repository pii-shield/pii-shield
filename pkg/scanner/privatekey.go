package scanner

import (
	"regexp"
	"strings"
)

// A private key written on one line, as JSON, a quoted string or a URL has it,
// is one long token to the tokenizer, framing and line breaks included, and
// the score of such a token says little. Its body is found by its framing.

const (
	keyBegin = "-----BEGIN"
	keyEnd   = "-----END"
)

var (
	// keyBeginRe matches the BEGIN marker of a private key. In a URL a space
	// is %20 or a plus sign. "BLOCK-----", the end of the PGP marker, can be
	// hidden by now as a value after the word KEY.
	keyBeginRe = regexp.MustCompile(`-----BEGIN(?:(?: |\+|%20)[A-Z0-9]+)*(?: |\+|%20)PRIVATE(?: |\+|%20)KEY(?:(?:(?: |\+|%20)BLOCK)?-----| \[HIDDEN[^\]]*\])`)

	// keyFillerRe matches what stands in a key body and is no part of the key:
	// line breaks and the markers of values that are already hidden.
	keyFillerRe = regexp.MustCompile(`\[HIDDEN[^\]]*\]|\\+[nrt]|%0[AaDd]|\s`)
)

// minKeyRun is the length of a base64 run that no ordinary word has.
const minKeyRun = 32

// hidePrivateKeys hides the body of every private key written on the scanned
// line. A body that the scan has hidden already stays as it is.
func (st *configState) hidePrivateKeys(line string) string {
	if !strings.Contains(line, keyBegin) {
		return line
	}
	var sb strings.Builder
	done, pos := 0, 0
	closed := true
	for {
		loc := keyBeginRe.FindStringIndex(line[pos:])
		if loc == nil {
			break
		}
		start := pos + loc[1]
		hidden := line[start-1] == ']' // a part of the key went with the marker
		end := start
		// Once no END is left, a line of many BEGIN markers is not searched
		// to its end for each of them.
		if closed {
			k := strings.Index(line[start:], keyEnd)
			if closed = k >= 0; closed {
				end += k
			}
		}
		if !closed {
			end = openKeyBodyEnd(line, start)
		}
		pos = end
		start, end = trimLineBreaks(line, start, end)
		if body := line[start:end]; holdsKey(body, hidden) && !st.isSafeRegexWhitelisted(body) {
			sb.WriteString(line[done:start])
			st.redactWithHMAC(body, st.entityLabel("private-key"), "signature", &sb)
			done = end
		}
	}
	if done == 0 {
		return line
	}
	sb.WriteString(line[done:])
	return sb.String()
}

// holdsKey reports whether the text between the markers still shows a part of
// a key, and is not a word or two such as "..." or "REDACTED". Next to a
// hidden part whatever is left belongs to the key.
func holdsKey(body string, hidden bool) bool {
	n := 0
	rest := keyFillerRe.ReplaceAllString(body, "")
	for i := 0; i < len(rest); i++ {
		if isAlnumByte(rest[i]) {
			n++
		}
	}
	return n >= minKeyRun || n > 0 && (hidden || strings.Contains(body, "[HIDDEN"))
}

// openKeyBodyEnd returns the end of a key body that has no END marker, or
// start when the text after BEGIN is no key but the rest of a sentence: a key
// starts with a long run of base64.
func openKeyBodyEnd(s string, start int) int {
	end, first := start, 0
	for end < len(s) {
		if strings.HasPrefix(s[end:], "[HIDDEN") {
			if n := strings.IndexByte(s[end:], ']'); n > 0 {
				end += n + 1
				continue
			}
		}
		if n := lineBreakAt(s[end:]); n > 0 {
			if first > 0 && first < minKeyRun {
				return start
			}
			end += n
			continue
		}
		if !isKeyBodyByte(s[end]) {
			break
		}
		if first < minKeyRun {
			first++
		}
		end++
	}
	if first < minKeyRun {
		return start
	}
	return end
}

// isKeyBodyByte reports whether c can stand in a line of a private key:
// base64, or its percent-encoded form.
func isKeyBodyByte(c byte) bool {
	return isAlnumByte(c) || c == '+' || c == '/' || c == '=' || c == '%'
}

// lineBreakAt returns the length of the line break that s starts with, or 0:
// a blank, a \n, \r or \t escape with any number of backslashes, or a
// percent-encoded one.
func lineBreakAt(s string) int {
	if s == "" {
		return 0
	}
	switch s[0] {
	case ' ', '\t':
		return 1
	case '\\':
		i := 1
		for i < len(s) && s[i] == '\\' {
			i++
		}
		if i < len(s) && strings.IndexByte("nrt", s[i]) >= 0 {
			return i + 1
		}
	case '%':
		if len(s) >= 3 && s[1] == '0' && strings.IndexByte("AaDd", s[2]) >= 0 {
			return 3
		}
	}
	return 0
}

// trimLineBreaks moves start and end past the line breaks around a key body.
func trimLineBreaks(s string, start, end int) (int, int) {
	for start < end {
		n := lineBreakAt(s[start:end])
		if n == 0 {
			break
		}
		start += n
	}
	// From the end, a break is found by where it could begin.
	for start < end {
		i := end - 1
		switch c := s[i]; {
		case strings.IndexByte("nrt", c) >= 0:
			for i > start && s[i-1] == '\\' {
				i--
			}
		case strings.IndexByte("AaDd", c) >= 0 && i-2 >= start:
			i -= 2
		}
		if n := lineBreakAt(s[i:end]); n == 0 || i+n != end {
			break
		}
		end = i
	}
	return start, end
}

// maxKeyLines is how many lines after a BEGIN marker can belong to the key
// when no END marker comes. An 8192-bit RSA key has about 100.
const maxKeyLines = 128

// keyBlock follows a private key written over several lines.
type keyBlock struct {
	left int  // how many more lines can belong to the key
	body bool // a full line of the key was seen
}

// next takes the next line of the stream and reports whether it is a line of
// the body of a private key. Lines of another writer may stand between them.
func (b *keyBlock) next(line string) bool {
	if b.left > 0 {
		b.left--
		if strings.Contains(line, keyEnd) {
			b.left = 0
			return false
		}
		start, end := keyBodyInLine(line)
		if end-start >= minKeyRun {
			b.body = true
			return true
		}
		// Only the last line of a key is short, and base64 comes in fours. A
		// word on a line of its own after a key that was cut off is no key.
		short := end - start
		if short > 0 && b.body && (short%4 == 0 || line[0] == '+' && short%4 == 3) {
			b.left = 0
			return true
		}
	}
	if strings.Contains(line, keyBegin) {
		if loc := keyBeginRe.FindStringIndex(line); loc != nil && !strings.Contains(line[loc[1]:], keyEnd) {
			b.left = maxKeyLines
			b.body = openKeyBodyEnd(line, loc[1]) > loc[1]
		}
	}
	return false
}

// keyBodyInLine returns the bounds of the base64 in a body line of a private
// key: the whole line, or its last word after a timestamp or a container
// name. A last word that is not the whole line has to be longer than words
// are.
func keyBodyInLine(line string) (start, end int) {
	trimmed := strings.TrimRight(line, " \t\r\"',")
	trimmed = strings.TrimSuffix(trimmed, `\n`) // a line of a string literal
	end = len(trimmed)
	start = end
	for start > 0 && isKeyBodyByte(line[start-1]) {
		start--
	}
	if start == 0 && end > 0 && line[0] == '+' {
		start++ // more often the marker of a diff line than a part of the key
	}
	whole := strings.Trim(line[:start], " \t\"'+-") == ""
	if !whole && (end-start < minKeyRun || line[start-1] != ' ' && line[start-1] != '\t') {
		return 0, 0
	}
	return start, end
}

// scanKeyBody hides the body line of a private key that keyBlock reported.
func (st *configState) scanKeyBody(line string) string {
	start, end := keyBodyInLine(line)
	var sb strings.Builder
	sb.WriteString(st.ScanAndRedact(line[:start])) // a log prefix
	st.redactWithHMAC(line[start:end], st.entityLabel("private-key"), "signature", &sb)
	sb.WriteString(line[end:])
	return sb.String()
}
