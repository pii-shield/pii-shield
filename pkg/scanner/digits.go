package scanner

// minCardDigits is the length of the shortest card number that
// FindLuhnSequences looks for.
const minCardDigits = 13

// hasCardRun reports whether line holds at least minCardDigits digits in a
// row, each at most one space or dash from the next (see digitsConnected). A
// line without such a run has no card number in it, and that is nearly every
// line.
//
// Such a run is minCardDigits bytes long or more, and one of any two bytes
// next to each other in it is a digit. So it is enough to look at two bytes in
// every minCardDigits+1, and to count only where one of them is a digit.
func hasCardRun(line string) bool {
	for i := minCardDigits - 1; i < len(line); {
		at := i
		if !isASCIIDigit(line[at]) {
			at--
			if !isASCIIDigit(line[at]) {
				i += minCardDigits // no run holds both bytes, the next one starts after them
				continue
			}
		}
		start := at
		for {
			if start >= 1 && isASCIIDigit(line[start-1]) {
				start--
			} else if start >= 2 && isASCIIDigit(line[start-2]) && digitsConnected(line, start-2, start) {
				start -= 2
			} else {
				break
			}
		}
		digits, end := 1, start
		for {
			if end+1 < len(line) && isASCIIDigit(line[end+1]) {
				end++
			} else if end+2 < len(line) && isASCIIDigit(line[end+2]) && digitsConnected(line, end, end+2) {
				end += 2
			} else {
				break
			}
			digits++
		}
		if digits >= minCardDigits {
			return true
		}
		i = end + minCardDigits + 1
	}
	return false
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
