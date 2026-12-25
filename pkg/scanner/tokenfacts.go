package scanner

import "unicode/utf8"

// tokenClass says which kinds of bytes a token holds, collected in one pass.
// The checks on a token each look for a few bytes of their own; the class
// answers at once that none of them is there, which is the usual case.
type tokenClass uint32

const (
	hasUpper tokenClass = 1 << iota
	hasLower
	hasDigit
	hasSymbol // ASCII punctuation and symbols
	hasWide   // a byte outside ASCII
	hasK      // k or K, without which no name ends in "key"
	hasEqual
	hasColon
	hasQuote // " or '
	hasBracket
	hasQuestion
	// hasStructure is set by the bytes of which one is in every token that
	// processTokenLogic takes apart: a pair, a quoted value, a URL or its
	// query, a marker, an escape. The full-width colon is not ASCII and is
	// asked for with hasWide.
	hasStructure
	// hasShape is set by the bytes of which one is in every token that isSafe
	// knows by its punctuation: a URL, an address, a path, a file name, a
	// decimal number, a snake_case name.
	hasShape
	// hasJoint is set by the bytes that separate the parts of a word compound.
	hasJoint
)

var byteClasses = func() (t [256]tokenClass) {
	for c := range t {
		switch b := byte(c); {
		case b >= utf8.RuneSelf:
			t[c] = hasWide
		case b >= 'A' && b <= 'Z':
			t[c] = hasUpper
		case b >= 'a' && b <= 'z':
			t[c] = hasLower
		case b >= '0' && b <= '9':
			t[c] = hasDigit
		case b > ' ' && b < 0x7f:
			t[c] = hasSymbol
		}
	}
	mark := func(bytes string, class tokenClass) {
		for i := 0; i < len(bytes); i++ {
			t[bytes[i]] |= class
		}
	}
	mark("kK", hasK)
	mark("=", hasEqual)
	mark(":", hasColon)
	mark(`"'`, hasQuote)
	mark("[", hasBracket)
	mark("?", hasQuestion)
	mark(":='\"`?[\\", hasStructure)
	mark(`:./\_`, hasShape)
	mark("-._/", hasJoint)
	return t
}()

func classOf(s string) tokenClass {
	var c tokenClass
	for i := 0; i < len(s); i++ {
		c |= byteClasses[s[i]]
	}
	return c
}

func (c tokenClass) has(any tokenClass) bool { return c&any != 0 }

const (
	// nestedHead is how much of a nested value nestedClassOf reads first.
	nestedHead = 256
	// anyClass stands for a token that was not read to its end: it may hold
	// any byte.
	anyClass = ^tokenClass(0)
)

// nestedClassOf is classOf for a value inside another token. When the first
// bytes of a long value show that it will be taken apart, the rest is not
// read: a value inside it comes back here at every level, and a full pass
// over the rest of a 2 MB a=a=a=... line at each level was most of the time
// of that line. processTokenClass uses the class of such a token only to skip
// checks, so anyClass changes the speed and not the result.
func nestedClassOf(s string) tokenClass {
	if len(s) <= nestedHead {
		return classOf(s)
	}
	head := classOf(s[:nestedHead])
	if head.has(hasStructure | hasWide) {
		return anyClass
	}
	return head | classOf(s[nestedHead:])
}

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
