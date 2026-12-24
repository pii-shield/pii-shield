package scanner

import (
	"regexp"
	"strings"
)

// publicIDRegex matches the ids that Hadoop, HDFS and services with request
// ids write on nearly every line. Each one is a known word followed by the
// numbers or the UUID its program puts there, and nothing else:
//
//	blk_-6670958622368987959, blk_1073741825_1001
//	job_1445144423722_0020, appattempt_1445144423722_0020_000001
//	attempt_1445144423722_0020_m_000001_0
//	container_e17_1445144423722_0020_01_000002
//	DFSClient_NONMAPREDUCE_1537864556_1
//	req-939eb332-c1c1-4e67-99b8-8695f8f1980a
//
// A bare UUID is kept already, so the word in front of it hides nothing new.
var publicIDRegex = regexp.MustCompile(`^(?:` +
	`blk_-?\d{5,19}(?:_\d{1,19})?|` +
	`(?:job|application|appattempt|task|attempt|jvm)_\d{12,13}_\d{4,6}(?:_[mr])?(?:_\d{6})?(?:_\d{1,10})?|` +
	`container_(?:e\d{1,4}_)?\d{12,13}_\d{4,6}_\d{2,6}_\d{6}|` +
	`DFSClient_NONMAPREDUCE_-?\d{1,10}_\d{1,6}|` +
	`(?:req|request|trace|job|task)[-_][0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}` +
	`)[.:;,]?$`)

// isPublicID reports whether token is such an id. The caller asks only about a
// token that is over the threshold and not under a sensitive key.
func isPublicID(token string) bool {
	i := strings.IndexAny(token, "_-")
	if i < 0 {
		return false
	}
	switch token[:i] {
	case "blk", "job", "application", "appattempt", "task", "attempt", "jvm",
		"container", "DFSClient", "req", "request", "trace":
		return publicIDRegex.MatchString(token)
	}
	return false
}

// dropPublicIDs removes from cards the numbers that are part of such an id:
// about one HDFS block number in fifty passes the card checks
// (blk_-4980916519894289629). A number under any other name (card_4111…,
// user_4111…) stays a card.
func dropPublicIDs(line string, cards []Range) []Range {
	kept := cards[:0]
	for _, c := range cards {
		start, end := c.Start, c.End
		for start > 0 && isIDByte(line[start-1]) {
			start--
		}
		for end < len(line) && isIDByte(line[end]) {
			end++
		}
		if !isPublicID(line[start:end]) {
			kept = append(kept, c)
		}
	}
	return kept
}

func isIDByte(c byte) bool {
	return isASCIILetter(c) || isASCIIDigit(c) || c == '_' || c == '-'
}

// isTraceIDKey reports whether key names the id of a trace, a span or a
// request, in any spelling: trace_id, traceId, TraceID, dd.trace_id,
// X-B3-TraceId, parent_span_id, X-Request-Id, req_id.
func isTraceIDKey(key string) bool {
	var words [maxKeyWords]string
	n := splitKeyWords(key, &words)
	if n == 0 {
		return false
	}
	switch words[n-1] {
	case "id":
		if n < 2 {
			return false
		}
		switch words[n-2] {
		case "trace", "span", "request", "req":
			return true
		}
	case "traceid", "spanid", "requestid", "reqid":
		return true
	}
	return false
}

// isTraceIDValue reports whether val has the exact format of such an id: 32
// or 16 hex characters in one case (W3C Trace Context, B3) or a UUID.
func isTraceIDValue(val string) bool {
	switch len(val) {
	case 16, 32:
		return isHexString(val) && (strings.ToLower(val) == val || strings.ToUpper(val) == val)
	case 36:
		return uuidRegex.MatchString(val)
	}
	return false
}

// isTraceIDUnderKey reports whether tok carries a trace, span or request id
// next to a key that says so: the value token after such a key and its
// separator (afterKey), or a one-token pair (trace_id=…, "traceId":"…"). The
// same hex without the key stays hidden, since a secret looks the same. A
// sensitive key (auth_request_id) and a custom rule for the value win.
func (st *configState) isTraceIDUnderKey(tok, afterKey string) bool {
	// This runs on every token, so the cheap test goes first: the value ends
	// the token, and all three formats end in 12 hex characters.
	end := len(tok)
	for end > 0 && strings.IndexByte(`,;"'`, tok[end-1]) >= 0 {
		end--
	}
	if end < 16 || !isHexString(tok[end-12:end]) {
		return false
	}
	key, val := afterKey, trimQuotes(strings.TrimRight(tok, ",;"))
	if !isTraceIDValue(val) {
		var ok bool
		if key, val, ok = splitCompactPair(tok); !ok {
			if key, val, ok = strings.Cut(tok, "="); !ok {
				return false
			}
			key, val = trimQuotes(key), trimQuotes(val)
		}
		val = strings.TrimRight(val, ",;")
		if !isTraceIDValue(val) {
			return false
		}
	}
	return isTraceIDKey(key) && !st.isSensitiveKey(key) && !st.matchesCustomRule(val)
}

// matchesCustomRule reports whether one of the user's own rules matches val.
func (st *configState) matchesCustomRule(val string) bool {
	if st.config.CombinedCustomRegex != nil {
		return st.config.CombinedCustomRegex.MatchString(val)
	}
	for _, rule := range st.config.CustomRegexes {
		if rule.Regexp.MatchString(val) {
			return true
		}
	}
	return false
}
