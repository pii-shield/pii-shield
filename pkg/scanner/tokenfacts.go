package scanner

import "unicode/utf8"

// byteSet is the set of ASCII bytes in a token, collected in one pass. The
// checks on a token each look for a few bytes of their own; the set answers
// at once that none of them is there, which is the usual case.
type byteSet struct {
	low, high uint64 // bytes 0-63 and 64-127
	nonASCII  bool
}

func byteSetOf(s string) byteSet {
	var b byteSet
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c < 64:
			b.low |= 1 << c
		case c < utf8.RuneSelf:
			b.high |= 1 << (c - 64)
		default:
			b.nonASCII = true
		}
	}
	return b
}

// has reports whether the token holds one of the ASCII bytes in other.
func (b byteSet) has(other byteSet) bool {
	return b.low&other.low|b.high&other.high != 0
}

// in reports whether s holds one of the bytes of b, where a set that is not
// ASCII only stands for every byte outside ASCII. It stops at the first one:
// processTokenLogic asks this at every level of a nested value, and a full
// pass over the rest of a 2 MB a=a=a=... line at each level was most of the
// time of that line.
func (b byteSet) in(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 64 && b.low>>c&1 != 0 || c >= 64 && c < utf8.RuneSelf && b.high>>(c-64)&1 != 0 || c >= utf8.RuneSelf && b.nonASCII {
			return true
		}
	}
	return false
}

var (
	// structureBytes are in every token that processTokenLogic takes apart:
	// a pair, a quoted value, a URL or its query, a marker, an escape. The
	// full-width colon puts every byte outside ASCII in the set.
	structureBytes = byteSetOf(":='\"`?[\\" + fullWidthColon)
	// safeShapeBytes are in every token that isSafe knows by its
	// punctuation: a URL, an address, a path, a file name, a decimal number,
	// a snake_case name.
	safeShapeBytes = byteSetOf(`:./\_`)
	// compoundBytes separate the parts of a word compound.
	compoundBytes = byteSetOf("-._/")
	digitBytes    = byteSetOf("0123456789")
)

// isUUID reports whether s is a UUID in its usual form: 8-4-4-4-12 hex
// characters, in any case.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
		} else if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}
