package scanner

import (
	"regexp"
	"strings"
)

// With Config.DisableEntropy a value is hidden for a reason that can be
// named: a custom rule, a sensitive key, a known format. How random it looks
// decides nothing.
//
// The score also covered for the formats: an issuer token in a URL parameter,
// with a full stop behind it or inside a path is not a token of its own, so no
// signature matched it, and the score hid it all the same. The body of a
// private key had no rule but the score. hideFormats and keyBlock take over
// both.

// embeddedSignature is a signature rule that matches at the start of a longer
// text.
type embeddedSignature struct {
	label  string
	prefix []string
	re     *regexp.Regexp
}

var (
	embeddedSignatures = func() (rules []embeddedSignature) {
		for _, r := range signatureRules {
			rules = append(rules, embeddedSignature{r.label, r.prefix, openEnded(r.re)})
		}
		return rules
	}()
	embeddedTelegramRe = openEnded(telegramBotTokenRe)

	// signatureStart has a bit for the second byte of a signature under its
	// first byte. Nearly every position of a line ends at this table.
	signatureStart = func() (t [256]uint32) {
		for _, r := range signatureRules {
			for _, p := range r.prefix {
				t[p[0]] |= 1 << (p[1] & 31)
			}
		}
		return t
	}()
)

func openEnded(re *regexp.Regexp) *regexp.Regexp {
	return regexp.MustCompile(strings.TrimSuffix(re.String(), "$"))
}

// signatureAt returns the length and the label of the signature that starts
// at the beginning of s and does not run on into more letters or digits.
func signatureAt(s string) (n int, label string) {
	if len(s) < minSignatureLength {
		return 0, ""
	}
	if isASCIIDigit(s[0]) {
		// The digits of the bot id come before the only colon that counts.
		i := 1
		for i < len(s) && i < 17 && isASCIIDigit(s[i]) {
			i++
		}
		if i == len(s) || s[i] != ':' {
			return 0, ""
		}
		if loc := embeddedTelegramRe.FindStringIndex(s); loc != nil && endsToken(s, loc[1]) {
			return loc[1], "telegram-bot-token"
		}
		return 0, ""
	}
	for i := range embeddedSignatures {
		rule := &embeddedSignatures[i]
		for _, p := range rule.prefix {
			if !strings.HasPrefix(s, p) {
				continue
			}
			if loc := rule.re.FindStringIndex(s); loc != nil && endsToken(s, loc[1]) {
				return loc[1], rule.label
			}
			break
		}
	}
	return 0, ""
}

// startsToken reports whether a token can start at i: after a byte that is no
// letter or digit, a \n escape, a percent escape (%3D), or the "/bot" that
// stands before a Telegram token in a URL path.
func startsToken(s string, i int) bool {
	if i == 0 || !isAlnumByte(s[i-1]) {
		return true
	}
	return i >= 2 && s[i-2] == '\\' && strings.IndexByte("nrt", s[i-1]) >= 0 ||
		i >= 3 && s[i-3] == '%' && isHexByte(s[i-2]) && isHexByte(s[i-1]) ||
		isASCIIDigit(s[i]) && strings.HasSuffix(s[:i], "/bot")
}

func endsToken(s string, i int) bool {
	return i == len(s) || !isAlnumByte(s[i]) && s[i] != '_'
}

const (
	keyBlockBegin = "-----BEGIN "
	keyBlockEnd   = "-----END "
	keyBlockName  = "PRIVATE KEY" // "PRIVATE KEY BLOCK" in PGP
)

// privateKeyBody finds the text after the BEGIN marker of a private key in s,
// up to its END marker or the end of s. closed says which of the two it was.
func privateKeyBody(s string) (start, end int, closed, ok bool) {
	for from := 0; ; {
		i := strings.Index(s[from:], keyBlockBegin)
		if i < 0 {
			return 0, 0, false, false
		}
		from += i + len(keyBlockBegin)
		// The key type stands between the two: "RSA ", "OPENSSH ", nothing.
		j := strings.Index(s[from:], "-----")
		if j < 0 {
			return 0, 0, false, false
		}
		start = from + j + len("-----")
		if !strings.HasSuffix(strings.TrimSuffix(s[from:from+j], " BLOCK"), keyBlockName) {
			continue // a certificate or a public key
		}
		if k := strings.Index(s[start:], keyBlockEnd); k >= 0 {
			return start, start + k, true, true
		}
		return start, len(s), false, true
	}
}

// isKeyBodyByte reports whether c can stand in a private key written on one
// line: base64 and the line breaks between its lines, as \n, \r or a space.
func isKeyBodyByte(c byte) bool {
	return isAlnumByte(c) || c == '+' || c == '/' || c == '=' || c == '\\' || c == ' ' || c == '\t'
}

// minKeyRun is the length of a base64 run that no ordinary word has.
const minKeyRun = 32

// openKeyBodyEnd returns the end of a key body that has no END marker, or
// start when the text after BEGIN is no key but the rest of a sentence.
func openKeyBodyEnd(s string, start int) int {
	end, run, longest := start, 0, 0
	for ; end < len(s) && isKeyBodyByte(s[end]); end++ {
		run++
		if c := s[end]; c == ' ' || c == '\t' || c == '\\' {
			run = 0
		}
		longest = max(longest, run)
	}
	if longest < minKeyRun {
		return start
	}
	return end
}

// trimLineBreaks moves start and end past the line breaks around a key body,
// written as white space or as \n and \r escapes with any number of
// backslashes.
func trimLineBreaks(s string, start, end int) (int, int) {
	for start < end {
		i := start
		for i < end && s[i] == '\\' {
			i++
		}
		if i > start && i < end && (s[i] == 'n' || s[i] == 'r') || i == start && (s[i] == ' ' || s[i] == '\t') {
			start = i + 1
			continue
		}
		break
	}
	for start < end {
		c := s[end-1]
		if c == ' ' || c == '\t' {
			end--
			continue
		}
		if (c == 'n' || c == 'r') && end-1 > start && s[end-2] == '\\' {
			end--
			for end > start && s[end-1] == '\\' {
				end--
			}
			continue
		}
		break
	}
	return start, end
}

// hideFormats hides the known formats that are left in a scanned line: issuer
// tokens anywhere in it, and a private key written on one line.
func (st *configState) hideFormats(line string) string {
	var sb strings.Builder
	done := 0
	hide := func(start, end int, label string) {
		sb.WriteString(line[done:start])
		st.redactWithHMAC(line[start:end], st.entityLabel(label), "signature", &sb)
		done = end
	}
	keyStart, keyEnd, closed, hasKey := privateKeyBody(line)
	hasBot := hasTelegramShape(line)
	for i := 0; i < len(line); i++ {
		if hasKey && i == keyStart {
			if !closed {
				keyEnd = openKeyBodyEnd(line, keyStart)
			}
			start, end := trimLineBreaks(line, keyStart, keyEnd)
			if start < end && !isRedacted(line[start:end]) {
				hide(start, end, "private-key")
			}
			next := keyEnd
			keyStart, keyEnd, closed, hasKey = privateKeyBody(line[next:])
			keyStart += next
			keyEnd += next
			if next > i {
				i = next - 1
				continue
			}
		}
		if c := line[i]; isASCIIDigit(c) {
			if !hasBot {
				continue
			}
		} else if t := signatureStart[c]; t == 0 || i+1 == len(line) || t>>(line[i+1]&31)&1 == 0 {
			continue
		}
		if !startsToken(line, i) {
			continue
		}
		n, label := signatureAt(line[i:])
		if n == 0 || st.isSafeRegexWhitelisted(line[i:i+n]) {
			continue
		}
		hide(i, i+n, label)
		i += n - 1
	}
	if done == 0 {
		return line
	}
	sb.WriteString(line[done:])
	return sb.String()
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
		if strings.Contains(line, keyBlockEnd) {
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
	if strings.Contains(line, keyBlockName) {
		if start, end, closed, ok := privateKeyBody(line); ok && !closed {
			b.left = maxKeyLines
			b.body = openKeyBodyEnd(line[:end], start) > start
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
	for start > 0 && isKeyBodyByte(line[start-1]) && line[start-1] != ' ' && line[start-1] != '\t' && line[start-1] != '\\' {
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
