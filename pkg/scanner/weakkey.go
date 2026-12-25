package scanner

import "strings"

// keyQualifiers are the words that make a "key" the credential itself
// (access_key, encryptionKey, ssh-key). A word of the sensitive list in front
// (secretKey, authKey) does the same and is found through the list.
var keyQualifiers = map[string]bool{
	"access": true, "account": true, "admin": true, "api": true, "app": true, "application": true,
	"activation": true, "aes": true, "client": true, "consumer": true, "crypto": true,
	"customer": true, "db": true, "database": true, "decrypt": true, "decryption": true,
	"deploy": true, "encrypt": true, "encryption": true, "gpg": true, "hmac": true, "host": true,
	"integration": true, "jwt": true, "kms": true, "license": true, "licence": true, "login": true,
	"master": true, "pgp": true, "private": true, "product": true, "recovery": true, "root": true,
	"rsa": true, "security": true, "server": true, "service": true, "session": true, "shared": true,
	"ssh": true, "ssl": true, "storage": true, "subscription": true, "symmetric": true, "tls": true,
	"user": true, "vault": true, "webhook": true, "wifi": true, "wpa": true,
}

// isFieldKeyName reports whether name is a lone "key" or a name that ends in
// the word (topologyKey, partition-key) with nothing in it that makes the key
// a credential. Such a name is as often a field that points at something: the
// file in a Kubernetes secret (key: ca.crt), a label, a column. apikey and
// sshkey, glued into one word, are not such names. A name in the user's own
// list or matched by their pattern is not one either, except "key" itself,
// which the built-in list has too.
func (st *configState) isFieldKeyName(name string) bool {
	// This runs on every token.
	if len(name) < 3 || !strings.EqualFold(name[len(name)-3:], "key") {
		return false
	}
	var parts [maxKeyWords]string
	words := parts[:splitKeyWords(name, &parts)]
	if len(words) == 0 || words[len(words)-1] != "key" ||
		st.sensitiveRegex != nil && st.sensitiveRegex.MatchString(name) {
		return false
	}
	for _, w := range words[:len(words)-1] {
		if found, _ := st.keyMatcher.find(w); found || keyQualifiers[w] {
			return false
		}
	}
	if len(words) > 1 {
		for _, entry := range st.config.SensitiveKeys {
			if strings.EqualFold(entry, name) {
				return false
			}
		}
	}
	return true
}

// isPlainFieldValue reports whether val, the value of a key that
// isFieldKeyName knows, says nothing secret: a word, words joined by . - _ /
// (app.kubernetes.io/name), the name of a file (tls.crt), or a number of up to
// three digits. A value with digits glued to a word (hunter2), a random run and
// the name of a secret (nested_secret) stay hidden. A value that passes is then
// scored like one without a key, so a signature still counts.
func (st *configState) isPlainFieldValue(val string) bool {
	val = strings.TrimRight(trimQuotes(strings.TrimRight(val, ",;")), ",;")
	if len(val) <= 3 && isDigits(val) {
		return val != ""
	}
	letters := 0
	for i := 0; i < len(val); i++ {
		switch {
		case isASCIILetter(val[i]):
			letters++
		case isASCIIDigit(val[i]) && letters >= 4:
			return false // hunter2.txt; v1 and h2 are fine
		default:
			letters = 0
		}
	}
	return isConfigFileName(val) || st.readsAsName(val, "_.-/") && !st.namesSecret(val)
}

// configFileExtensions end the names of the files that a Kubernetes Secret or
// ConfigMap holds.
var configFileExtensions = map[string]bool{
	"cer": true, "cfg": true, "conf": true, "crt": true, "env": true, "ini": true, "json": true,
	"key": true, "pem": true, "properties": true, "pub": true, "toml": true, "txt": true,
	"xml": true, "yaml": true, "yml": true,
}

// isConfigFileName reports whether val is such a name, with no digit in it:
// tls.crt, tls.key, application.yaml. The abbreviations in it do not read as
// words.
func isConfigFileName(val string) bool {
	dot := strings.LastIndexByte(val, '.')
	if dot < 1 || dot > 24 || !configFileExtensions[val[dot+1:]] {
		return false
	}
	for i := 0; i < dot; i++ {
		if !isASCIILetter(val[i]) && strings.IndexByte("-_.", val[i]) < 0 {
			return false
		}
	}
	return true
}

// isTwoWordKey reports whether tok, a key with or without its value, is the
// second word of a name written with a space (license key: winter, the api
// key=winter). before is the token in front of it. In a log line that token can
// also be an earlier value, and the key then counts as before.
func (st *configState) isTwoWordKey(before, tok string) bool {
	end := 0
	for end < len(tok) && tok[end] != ':' && tok[end] != '=' {
		end++
	}
	return st.isFieldKeyName(tok[:end]) && tok[0] != '"' && tok[0] != '\'' && isAllLetters(before)
}

// isPlainUnderFieldKey reports whether key, a sensitive one, leaves val alone.
func (st *configState) isPlainUnderFieldKey(key, val string) bool {
	return st.isFieldKeyName(key) && st.isPlainFieldValue(val)
}
