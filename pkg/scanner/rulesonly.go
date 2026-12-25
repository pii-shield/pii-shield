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
// private key had no rule but the score. hideSignatures takes over the first,
// keyBlock the second (privatekey.go).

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

// hideLeftover hides what the token by token scan of a line has left and only
// a look at the whole line finds.
func (st *configState) hideLeftover(line string) string {
	line = st.hidePrivateKeys(line)
	if st.config.DisableEntropy {
		line = st.hideSignatures(line)
	}
	return line
}

// hideSignatures hides the issuer tokens that are left in a scanned line,
// wherever they stand in it.
func (st *configState) hideSignatures(line string) string {
	var sb strings.Builder
	done := 0
	hasBot := hasTelegramShape(line)
	for i := 0; i < len(line); i++ {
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
		sb.WriteString(line[done:i])
		st.redactWithHMAC(line[i:i+n], st.entityLabel(label), "signature", &sb)
		done = i + n
		i = done - 1
	}
	if done == 0 {
		return line
	}
	sb.WriteString(line[done:])
	return sb.String()
}
