package scanner

import "strings"

// maxKeyNameLen bounds the names endsInSecretWords takes apart.
const maxKeyNameLen = 128

// endsInSecretWords reports whether key is the name of a field and its last
// words say that the value is a secret:
//
//	OPSGENIE_API_KEY, backblaze.b2.access-key, API_KEY_2
//	cloudflareApiKey, grafanaAdminPassword
//
// The name of a product scores like random letters, so the length and score
// guard in isSensitiveKey took such a name for a secret and not for a key. The
// word "key" alone does not count, since a random token can end in it: a word
// that goes with it has to stand in front.
func endsInSecretWords(key string) bool {
	if len(key) > maxKeyNameLen {
		return false
	}
	last, prev := "", ""
	for end := len(key); end > 0; {
		start := keyWordStart(key, end)
		word := key[start:end]
		if !isKeyWord(word, start == 0 || isKeySeparator(key[start-1])) {
			return false
		}
		switch {
		case isDigits(word) && last == "":
			// API_KEY_2
		case last == "":
			last = word
		case prev == "":
			prev = word
		}
		end = start
		if end > 0 && isKeySeparator(key[end-1]) {
			end--
			if end == 0 {
				return false
			}
		}
	}
	switch strings.ToLower(last) {
	case "password", "passwd", "passphrase", "secret", "token", "apikey":
		return prev != ""
	case "key":
		switch strings.ToLower(prev) {
		case "api", "access", "secret", "private", "auth", "encryption", "signing", "master", "account", "app", "consumer", "subscription":
			return true
		}
	}
	return false
}

// keyWordStart returns where the word of key that ends at end starts: after a
// separator, or at a capital that follows a small letter (apiKey), or a digit
// when a word starts there (b2ApiKey, and not K8S).
func keyWordStart(key string, end int) int {
	i := end
	for i > 0 && !isKeySeparator(key[i-1]) {
		i--
		if i > 0 && isUpperASCII(key[i]) && (isLowerASCII(key[i-1]) || isASCIIDigit(key[i-1]) && i+1 < end && isLowerASCII(key[i+1])) {
			break
		}
	}
	return i
}

func isKeySeparator(c byte) bool { return c == '_' || c == '-' || c == '.' }

// isKeyWord reports whether w can be one word of a name: letters with at most
// two digits after them (auth0). The first word after a separator can also be a
// number of one or two digits or a short product name with digits inside (k8s).
// Further into a run of joined words those, and single letters, are what
// random text splits into.
func isKeyWord(w string, first bool) bool {
	letters, digits, mixed := 0, 0, false
	for i := 0; i < len(w); i++ {
		switch {
		case isASCIILetter(w[i]):
			letters++
			mixed = mixed || digits > 0
		case isASCIIDigit(w[i]):
			digits++
		default:
			return false
		}
	}
	if digits > 2 || letters+digits == 0 {
		return false
	}
	if first {
		return !mixed || len(w) <= 4
	}
	return !mixed && letters > 0 && len(w) >= 2
}

// isWrittenAsName reports whether key is two words or more, each in one case or
// capitalised: LAUNCHDARKLY_KEY, launch-darkly.key2, launchDarklyKey. Joined
// words need three letters, since random letters split into shorter ones.
func isWrittenAsName(key string) bool {
	if len(key) > maxKeyNameLen {
		return false
	}
	words := 0
	for end := len(key); end > 0; words++ {
		start := keyWordStart(key, end)
		joined := start > 0 && !isKeySeparator(key[start-1]) || end < len(key) && !isKeySeparator(key[end])
		if !isCasedWord(key[start:end], joined) {
			return false
		}
		end = start
		if end > 0 && isKeySeparator(key[end-1]) {
			end--
		}
	}
	return words > 1
}

// isCasedWord reports whether w is letters in one case or capitalised, with at
// most two digits after them, or a number of one or two digits on its own.
func isCasedWord(w string, joined bool) bool {
	letters := strings.TrimRight(w, "0123456789")
	if len(w)-len(letters) > 2 || w == "" {
		return false
	}
	if joined && len(letters) < 3 {
		return false
	}
	upper, lower := 0, 0
	for i := 0; i < len(letters); i++ {
		switch {
		case isLowerASCII(letters[i]):
			lower++
		case isUpperASCII(letters[i]):
			upper++
		default:
			return false
		}
	}
	return upper == 0 || lower == 0 || upper == 1 && isUpperASCII(letters[0])
}
