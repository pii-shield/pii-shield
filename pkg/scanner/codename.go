package scanner

import "strings"

// codeNameMinWords is how many words a code name must hold. Two words and a
// number joined by a symbol are how people build passwords (Summer$Winter,
// JohnSmith@123); a class with its member or its line number, or a
// pipe-delimited log prefix, has three or more.
const codeNameMinWords = 3

// codeNameComplexity scores token as its most complex word when it is a name
// that a program printed, and reports whether it is one:
//
//	QuorumCnxManager$Listener@493             class, inner class, source line
//	com.example.app.SyncJobService@7317849d   Java Object.toString
//	606|Step_LSC|30002312|onStandStepChanged  pipe-delimited log prefix
//	com.example.mail/.ui.ComposeMailActivity  Android component
//	local@node-admin1                         user and host in syslog
//
// isWordCompound does not know the separators $ @ | : and reads a run of
// capitals (NIOServerCnxn) as a random one. Here every run of letters must
// split into words, and every other part must be a short number, so a random
// run anywhere in the token leaves the whole token to calculateComplexity.
//
// The caller asks only about a token that is over the threshold and has no
// sensitive key or context word in front of it: a password can be shaped like
// a name, and next to such a word it must stay hidden. A token that names a
// secret itself (see namesSecret) is not a code name either.
func (st *configState) codeNameComplexity(token string) (float64, bool) {
	if st.config.DisableBigramCheck || len(token) < 5 || len(token) > 128 ||
		!strings.ContainsAny(token, "$@|:-_/") {
		return 0, false
	}
	name, host := token, false
	if at := strings.IndexByte(token, '@'); at >= 0 {
		tail := token[at+1:]
		switch {
		case isObjectAddress(tail):
			name = token[:at]
		case isLowerWord(token[:at]) && strings.IndexByte(tail, '-') > 0 && isHostName(tail):
			host = true
		default:
			return 0, false
		}
	}
	if !host && !hasCodeNameSeparators(name) {
		return 0, false
	}

	var c codeNameParts
	for i := 0; i < len(name); {
		switch b := name[i]; {
		case isASCIILetter(b):
			j := i + 1
			for j < len(name) && isASCIILetter(name[j]) {
				j++
			}
			// The v of a version (mapreduce.v2.app) is no word, its number is
			// checked below.
			if name[i:j] != "v" && !c.addLetters(st, name[i:j]) {
				return 0, false
			}
			i = j
			// HttpServer2, airbears2: up to two digits may end a word.
			for i < len(name) && i-j < 2 && isASCIIDigit(name[i]) {
				i++
			}
			if i < len(name) && (isASCIIDigit(name[i]) || i > j && isLowerASCII(name[i])) {
				return 0, false
			}
		case isASCIIDigit(b):
			j := i + 1
			for j < len(name) && isASCIIDigit(name[j]) {
				j++
			}
			// A year after a host-like word (john@smith-2019) is a password
			// habit; the numbers in host names are short.
			if j-i > 8 || host && j-i > 3 || j < len(name) && isASCIILetter(name[j]) {
				return 0, false
			}
			c.numbers++
			i = j
		case strings.IndexByte("$@|:-_/.", b) >= 0:
			i++
		default:
			return 0, false
		}
	}
	// A host name that carries its own address (airbears2-10-142-110-255) has
	// one word and four numbers.
	addressed := c.words == 1 && c.acronyms == 0 && c.numbers == 4
	// Groups of letters in one case (abcdef|ghijkl|mnopqr) are what a code
	// generator prints, and about 4% of random ones pass the letter-pair test.
	// Capitalised words or a dotted package name are the sign of a program.
	written := c.capitalised || strings.Count(name, ".") >= 2
	if !c.long || c.acronyms > c.words ||
		!host && !addressed && (!written || c.words+c.acronyms < codeNameMinWords) ||
		c.sum/float64(c.pairs) <= sentenceWordMinBigramAvg || st.namesSecret(token) {
		return 0, false
	}
	// Scoring the words is the costly part, so it waits until name has passed.
	best := 0.0
	for i := 0; i < len(name); i++ {
		j := i
		for j < len(name) && isASCIILetter(name[j]) {
			j++
		}
		for run := name[i:j]; run != ""; {
			n, acronym := nextCodeWord(run)
			if !acronym {
				best = max(best, st.calculateRawComplexity(run[:n]))
			}
			run = run[n:]
		}
		i = j
	}
	return best, true
}

// codeNameParts sums up the words of a code name.
type codeNameParts struct {
	words, acronyms, numbers int
	long                     bool // a word of four or more letters
	capitalised              bool // a word such as Server
	sum                      float64
	pairs                    int
}

// addLetters splits a run of letters into camelCase words and capital-letter
// abbreviations (NIO, Server, Cnxn) and reports whether it reads as such. A
// word has three letters or more; two are enough for a lowercase one that
// starts the run (onReceive, the mm in com.tencent.mm).
func (c *codeNameParts) addLetters(st *configState, run string) bool {
	for i := 0; i < len(run); {
		n, acronym := nextCodeWord(run[i:])
		word := run[i : i+n]
		if acronym {
			c.acronyms++
			i += n
			continue
		}
		if n < 2 || n == 2 && (i > 0 || isUpperASCII(word[0])) {
			return false
		}
		c.words++
		c.long = c.long || n >= 4
		c.capitalised = c.capitalised || isUpperASCII(word[0]) && isLowerASCII(word[1])
		for k := 1; k < n; k++ {
			c.sum += st.letterBigram(word[k-1], word[k])
			c.pairs++
		}
		i += n
	}
	return true
}

// nextCodeWord returns the length of the word that run, which is letters
// only, starts with, and whether it is an abbreviation of two to four
// capitals.
func nextCodeWord(run string) (n int, acronym bool) {
	for n < len(run) && isUpperASCII(run[n]) {
		n++
	}
	if n > 1 {
		if n < len(run) {
			n-- // the last capital starts the next word
		}
		return n, n > 1 && n < 5
	}
	for n < len(run) && isLowerASCII(run[n]) {
		n++
	}
	return n, false
}

// hasCodeNameSeparators reports whether the separators in name are laid out
// the way programs write them. A slash counts only after a dotted package
// name (com.example.mail/.ui.ComposeMailActivity): in a User-Agent product
// (MobileSafari/604.1) and in a URL path it means something else.
func hasCodeNameSeparators(name string) bool {
	if slash := strings.IndexByte(name, '/'); slash >= 0 && strings.Count(name[:slash], ".") < 1 {
		return false
	}
	if d := strings.IndexByte(name, '$'); d >= 0 && (d == 0 || d+1 == len(name) || !isASCIILetter(name[d-1]) && !isASCIIDigit(name[d-1]) || !isUpperASCII(name[d+1])) {
		return false
	}
	return true
}

// isObjectAddress reports whether s, the text after @, is a source line
// (Listener@493) or the hash that Java prints for an object
// (BinderProxy@2bd79ce).
func isObjectAddress(s string) bool {
	if s == "" || len(s) > 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

func isLowerWord(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isLowerASCII(s[i]) {
			return false
		}
	}
	return len(s) >= 3
}

func isHostName(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isLowerASCII(s[i]) && !isASCIIDigit(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}
