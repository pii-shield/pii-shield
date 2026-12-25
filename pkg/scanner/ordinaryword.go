package scanner

import "bytes"

// weakSecretWords are the sensitive words short enough to sit inside ordinary
// ones: auth in author, key in keyboard, pass in bypass, sign in assigned.
var weakSecretWords = map[string]bool{"auth": true, "key": true, "pass": true, "sign": true}

// ordinaryWords hold a weak secret word and name no secret. The list is
// closed on purpose. A rule by position (the secret word at the start or the
// end) cannot tell author from authkey or monkey from apikey, and names glued
// from two words (dbpass, authtoken, userauth) must stay sensitive, so a word
// that is not here counts as before.
var ordinaryWords = map[string]bool{
	"author": true, "authors": true, "authored": true, "authority": true, "authorities": true,

	"keyboard": true, "keyboards": true, "keychain": true, "keycode": true, "keycodes": true,
	"keyframe": true, "keyframes": true, "keyguard": true, "keymap": true, "keynote": true,
	"keypad": true, "keyspace": true, "keystroke": true, "keystrokes": true,
	"keyword": true, "keywords": true,
	"donkey": true, "hockey": true, "jockey": true, "monkey": true, "turkey": true, "whiskey": true,

	"passage": true, "passed": true, "passenger": true, "passengers": true, "passes": true,
	"passing": true, "passive": true,
	"bypass": true, "bypassed": true, "compass": true, "overpass": true, "surpass": true,
	"trespass": true, "underpass": true,

	"signal": true, "signaled": true, "signals": true, "significance": true, "significant": true,
	"assign": true, "assigned": true, "assignee": true, "assigning": true, "assignment": true,
	"assignments": true, "assigns": true, "reassign": true, "reassigned": true, "unassigned": true,
	"design": true, "designed": true, "designer": true, "designs": true, "resign": true,
	"resigned": true, "unsigned": true,
}

// minOrdinaryWord is the length of the shortest of them.
const minOrdinaryWord = 6

// userauthMessages follow "userauth" in the names of the SSH protocol
// messages (RFC 4252) and of the sshd functions that handle them
// (input_userauth_request), which carry no credential in a log.
var userauthMessages = map[string]bool{"request": true, "failure": true, "success": true, "banner": true}

// secretWordIsOrdinary reports whether every sensitive word that name
// contains is a weak one inside an ordinary word: author, KeyguardMonitor,
// AssignedMaps. The caller has found a sensitive word in name. An entry of
// the user's own list, "author" too, is never taken for an ordinary word.
func (st *configState) secretWordIsOrdinary(name string) bool {
	if len(name) > 128 {
		return false
	}
	// low is name in lowercase, masked is the same without the ordinary
	// words. Both live on the stack.
	var lowBuf, maskedBuf [128]byte
	low, masked := lowBuf[:len(name)], maskedBuf[:len(name)]
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			return false
		}
		low[i] = lowerASCIIByte(name[i])
	}
	found := false
	for i := 0; i < len(name); {
		end := nameWordEnd(name, i)
		if end == i {
			i++
			continue
		}
		if end-i >= minOrdinaryWord {
			word := low[i:end]
			ordinary := ordinaryWords[string(word)]
			if !ordinary && string(word) == "userauth" && end < len(name) {
				ordinary = userauthMessages[string(low[end+1:nameWordEnd(name, end+1)])]
			}
			if ordinary {
				if !found {
					copy(masked, low)
					found = true
				}
				clear(masked[i:end])
			}
		}
		i = end
	}
	// The usual case, api_key or imagePullSecrets: no ordinary word at all.
	if !found {
		return false
	}
	for _, entry := range st.config.SensitiveKeys {
		in := low
		if weakSecretWords[entry] {
			in = masked
		}
		if bytes.Contains(in, []byte(entry)) {
			return false
		}
	}
	return true
}

// nameWordEnd returns the end of the word of name that starts at i: a run of
// letters up to a camelCase boundary (Keyguard|Monitor, SSL|Author). It
// returns i when there is no letter there.
func nameWordEnd(name string, i int) int {
	j := i
	for j < len(name) && isASCIILetter(name[j]) {
		if j > i && isUpperASCII(name[j]) &&
			(isLowerASCII(name[j-1]) || j+1 < len(name) && isLowerASCII(name[j+1])) {
			break
		}
		j++
	}
	return j
}
