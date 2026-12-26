package scanner

import "strings"

// A password in a URL can hold a byte that separates tokens elsewhere:
//
//	postgres://app:win[ter]73@db/orders
//	postgres://app:${DB_PASSWORD}@db/orders
//	postgres://app:{{ .Values.db.password }}@db/orders
//
// Cut there, the URL lost its user:password@ form: the password came out in
// part or whole, and the host after a reference was hidden as a value.

// userinfoEnd returns where to go on reading the token segment[start:i], a URL
// in whose user:password@ part the separator at i stands, or 0 when it is no
// such part and the separator ends the token as usual.
func (st *configState) userinfoEnd(segment string, start, i int) int {
	scheme := strings.LastIndex(segment[start:i], "://")
	if scheme < 0 {
		return 0
	}
	auth := segment[start+scheme+3 : i]
	if strings.ContainsAny(auth, "/?#@=&") {
		return 0
	}
	_, password, inPassword := strings.Cut(auth, ":")
	if segment[i] == '{' {
		// A reference is the whole user name or the whole password.
		part := auth
		if inPassword {
			part = password
		}
		if part == "" || part == "$" {
			from := i - len(part)
			if n := st.referenceLen(segment[from:]); n > 0 && from+n < len(segment) {
				if next := segment[from+n]; next == '@' || next == ':' && !inPassword {
					return from + n
				}
			}
		}
	}
	// http://db:5432,http://cache:6379 is a port and a list.
	if !inPassword || password != "" && isDigits(password) {
		return 0
	}
	for k := i; k < len(segment); k++ {
		switch segment[k] {
		case '@':
			return k
		case ' ', '\t', '\r', '\n', '"', '\'', '`', '<', '>', '/', '\\':
			return 0
		case '[':
			if strings.HasPrefix(segment[k:], "[HIDDEN") {
				return 0
			}
		}
	}
	return 0
}
