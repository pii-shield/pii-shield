package scanner

// minCardDigits is the length of the shortest card number that
// FindLuhnSequences looks for.
const minCardDigits = 13

// maxCardDigits is the length of the longest one.
const maxCardDigits = 19

// nextCardRun finds the first run of at least minCardDigits digits, each at
// most one space or dash from the next (see digitsConnected), that starts at
// from or later. from must not be inside a run. It returns the place of the
// first digit and of the last one, and ok is false when there is none: nearly
// every line has no such run, and so no card number.
//
// Such a run is minCardDigits bytes long or more, and one of any two bytes
// next to each other in it is a digit. So it is enough to look at two bytes in
// every minCardDigits+1, and to count only where one of them is a digit.
func nextCardRun(line string, from int) (start, end int, ok bool) {
	for i := from + minCardDigits - 1; i < len(line); {
		start = i
		if !isASCIIDigit(line[start]) {
			start--
			if !isASCIIDigit(line[start]) {
				i += minCardDigits // no run holds both bytes, the next one starts after them
				continue
			}
		}
		for {
			if start >= 1 && isASCIIDigit(line[start-1]) {
				start--
			} else if start >= 2 && isASCIIDigit(line[start-2]) && digitsConnected(line, start-2, start) {
				start -= 2
			} else {
				break
			}
		}
		// The same look at two bytes, now from the start of the run.
		if far := start + minCardDigits - 1; far >= len(line) || !isASCIIDigit(line[far]) && !isASCIIDigit(line[far-1]) {
			i = far + minCardDigits
			continue
		}
		digits := 1
		end = start
		for next := nextConnectedDigit(line, end); next > 0; next = nextConnectedDigit(line, end) {
			end = next
			digits++
		}
		if digits >= minCardDigits {
			return start, end, true
		}
		i = end + minCardDigits + 1
	}
	return 0, 0, false
}

// nextConnectedDigit returns the place of the digit that follows the one at i
// in its run, or 0 at the end of the run.
func nextConnectedDigit(line string, i int) int {
	if i+1 < len(line) && isASCIIDigit(line[i+1]) {
		return i + 1
	}
	if i+2 < len(line) && isASCIIDigit(line[i+2]) && digitsConnected(line, i, i+2) {
		return i + 2
	}
	return 0
}

// numberByte says what a byte can be to findShapedNumbers.
type numberByte uint8

const (
	// startsNumber: a digit, or the '+' or '(' in front of one.
	startsNumber numberByte = 1 << iota
	// gluesNumber: on the left of a number it makes that number the tail of
	// something else (see phoneGlue).
	gluesNumber
	// followsKey: it can stand between a key and its number (see
	// phoneKeyBefore).
	followsKey
)

var numberBytes = func() (t [256]numberByte) {
	for c := range t {
		b := byte(c)
		if isASCIIDigit(b) || b == '+' || b == '(' {
			t[c] |= startsNumber
		}
		if phoneGlue(b) {
			t[c] |= gluesNumber
		}
		switch b {
		case ':', '=', ' ', '"', '\'', '(':
			t[c] |= followsKey
		}
	}
	return t
}()

// canFollowKey reports whether the number at i can have a key in front of it.
// It only saves the walk back over the key: a true is checked there.
func canFollowKey(line string, i int) bool {
	if i < 2 || numberBytes[line[i-1]]&followsKey == 0 {
		return false
	}
	// Only the separator and more spaces go before a space.
	before := line[i-2]
	return line[i-1] != ' ' || before == ':' || before == '=' || before == ' '
}

// keyEndings holds the last two letters of every word that can end the key of
// a number (see matchKeyedNumber). Most of the numbers after a ':' or a '=' in
// a log are parts of a time or a counter, and the ending of what stands in
// front of them says so without splitting it into words.
var keyEndings = func() (t [26 * 26]bool) {
	add := func(w string) { t[int(w[len(w)-2]-'a')*26+int(w[len(w)-1]-'a')] = true }
	for _, words := range []map[string]bool{phoneKeyWords, idDocumentWords, sessionKeyWords, otpKeyWords, dobKeyWords} {
		for w := range words {
			add(w)
		}
	}
	// The words that the checks name themselves.
	for _, w := range []string{"id", "number", "no", "num", "nr", "contact", "identity", "security", "record", "code", "date", "birth"} {
		add(w)
	}
	return t
}()

// endsLikeNumberKey reports whether the last word of key can be one of those.
func endsLikeNumberKey(key string) bool {
	n := len(key)
	for n > 0 && (key[n-1] == '_' || key[n-1] == '-' || key[n-1] == '.') {
		n--
	}
	if n < 2 {
		return false
	}
	a, b := key[n-2]|0x20, key[n-1]|0x20
	return 'a' <= a && a <= 'z' && 'a' <= b && b <= 'z' && keyEndings[int(a-'a')*26+int(b-'a')]
}
