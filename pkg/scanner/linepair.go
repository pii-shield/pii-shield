package scanner

import "strings"

// PairFollower follows a generic pair written over several lines, as a
// Kubernetes env list or indented JSON has it:
//
//   - name: DB_PASSWORD
//     value: winter2024
//
// A line is scanned on its own, so nothing on the second one said that its
// value is a password. The follower sees the lines of one stream in input
// order and reports which of them carry such a value; the zero value is ready
// to use. It holds no text of the stream, only the column of the name.
type PairFollower struct {
	armed bool
	col   int // the column where the name key starts
	key   keyBlock
}

// Next takes the next line of the stream and reports whether it carries the
// value of a pair whose name, on an earlier line, is a sensitive key, or, with
// Config.DisableEntropy, a part of a private key that began above. Such a
// line goes to ScanAndRedactNamedValue instead of ScanAndRedact.
func (f *PairFollower) Next(line string) bool {
	return f.next(cfgState(), line)
}

func (f *PairFollower) next(st *configState, line string) bool {
	if st.config.DisableEntropy && f.key.next(line) {
		return true
	}
	col := lineKeyColumn(line)
	if !f.armed {
		// Nearly every line of a log leaves here: it does not start with one
		// of the keys that open a pair (key, name, setting).
		if i := col + 1; col == len(line) ||
			strings.IndexByte("kKnNsS", line[col]) < 0 &&
				(line[col] != '"' && line[col] != '\'' || i == len(line) || strings.IndexByte("kKnNsS", line[i]) < 0) {
			return false
		}
	}
	key, val, ok := cutLineKey(line[col:])
	if ok && isGenericNameKey(key) && st.isSensitiveKey(lineValue(line[col+val:])) {
		f.armed, f.col = true, col
		return false
	}
	if !f.armed || col > f.col {
		// A deeper line belongs to a field of the same item.
		return false
	}
	// The value stands in the same column as the name. Anything to the left
	// of it, a line that is not a field, and the start of the next item end
	// the pair.
	if col < f.col || !ok || isGenericNameKey(key) || startsItem(line[:col]) {
		f.armed = false
		return false
	}
	if !isGenericValueKey(key) {
		return false
	}
	// A diff has the old value and the new one under one name.
	f.armed = line[0] == '-'
	return true
}

// lineKeyColumn returns where the first key of a line starts: after the
// indentation, a list dash, the marker of a diff line and an opening bracket.
func lineKeyColumn(line string) int {
	col := 0
	for col < len(line) && strings.IndexByte(" \t+-[{", line[col]) >= 0 {
		col++
	}
	return col
}

func isGenericNameKey(k string) bool {
	return strings.EqualFold(k, "key") || strings.EqualFold(k, "name") || strings.EqualFold(k, "setting")
}

// startsItem reports whether what stands before the first key of a line opens
// a list item or an object: "- ", "{". The marker of a diff line stands in
// column 0, away from the key.
func startsItem(prefix string) bool {
	return strings.IndexByte(prefix, '{') >= 0 || strings.HasSuffix(prefix, "- ")
}

// cutLineKey cuts the key off a line that starts with one, `name: x`,
// `"name": "x"` or `name = "x"`. val is where the value starts.
func cutLineKey(s string) (key string, val int, ok bool) {
	i := 0
	if s != "" && (s[0] == '"' || s[0] == '\'') {
		end := strings.IndexByte(s[1:], s[0])
		if end < 0 {
			return "", 0, false
		}
		key, i = s[1:1+end], end+2
	} else {
		for i < len(s) && (isASCIILetter(s[i]) || isASCIIDigit(s[i]) || strings.IndexByte("_-.", s[i]) >= 0) {
			i++
		}
		key = s[:i]
	}
	i = skipBlanks(s, i)
	if key == "" || i == len(s) || s[i] != ':' && s[i] != '=' {
		return "", 0, false
	}
	return key, skipBlanks(s, i+1), true
}

func skipBlanks(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// lineValue returns the value that fills the rest of a line, without its
// quotes, the comma of a JSON field and a YAML comment.
func lineValue(s string) string {
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	s = trimQuotes(strings.TrimSuffix(strings.TrimRight(s, " \t\r"), ","))
	if strings.ContainsAny(s, " \t\"',{}[]") {
		return "" // a phrase or more fields, not one word
	}
	return s
}

// ScanAndRedactNamedValue is ScanAndRedact for a line that PairFollower.Next
// reported: its value is hidden as the value of a sensitive key is.
func ScanAndRedactNamedValue(line string) string {
	return cfgState().scanNamedValue(line)
}

func (st *configState) scanNamedValue(line string) string {
	col := lineKeyColumn(line)
	key, val, ok := cutLineKey(line[col:])
	val += col
	if st.config.DisableEntropy && (!ok || !isGenericValueKey(key)) {
		if start, end := keyBodyInLine(line); start < end {
			return st.scanKeyBody(line)
		}
	}
	if !ok || isValueReference(line[val:]) {
		return st.ScanAndRedact(line)
	}
	var sb strings.Builder
	sb.Grow(len(line) + 100)
	sb.WriteString(strings.ToValidUTF8(line[:val], "\uFFFD"))
	st.scanCarved(line[val:], &sb, 0, segmentState{
		pendingKeySensitive: true,
		isInValuePos:        true,
		valueOfQuotedKey:    line[col] == '"' || line[col] == '\'',
	})
	if st.config.DisableEntropy {
		return st.hideFormats(sb.String())
	}
	return sb.String()
}

// isValueReference reports whether a YAML value holds no text of its own: a
// reference to another variable of the container, $(DB_HOST), or the header of
// a block whose text is on the lines below.
func isValueReference(v string) bool {
	v = lineValue(v)
	switch v {
	case "|", "|-", "|+", ">", ">-", ">+":
		return true
	}
	return strings.HasPrefix(v, "$(") && strings.IndexByte(v, ')') == len(v)-1
}
