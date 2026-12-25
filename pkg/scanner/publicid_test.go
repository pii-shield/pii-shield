package scanner

import (
	"strings"
	"testing"
)

const testTraceID = "4bf92f3577b34da6a3ce929d0e0e4736" // the example from W3C Trace Context

func TestPublicIDNotRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		"PacketResponder 1 for block blk_38865049064139660 terminating",
		"PacketResponder 0 for block blk_-6952295868487656571 terminating",
		"Progress of TaskAttempt attempt_1445144423722_0020_m_000001_0 is : 0.10875365",
		"Created MRAppMaster for application appattempt_1445144423722_0020_000001",
		"Assigned container container_e17_1445144423722_0020_01_000002 to attempt",
		"Failed to renew lease for [DFSClient_NONMAPREDUCE_1537864556_1] for 30 seconds",
		"nova.compute.claims [req-939eb332-c1c1-4e67-99b8-8695f8f1980a - - -] ok",
		"GET http://rm.example:8088/proxy/application_1445144423722_0020/ 200",
		"ERROR blk_-6952295868487656571 is corrupt", // a context word lowers the threshold
		"trace_id=" + testTraceID,
		"traceId: " + testTraceID,
		"trace_id = " + testTraceID,
		"X-Request-Id: " + testTraceID,
		"X-B3-TraceId: " + strings.ToUpper(testTraceID),
		`{"trace_id":"` + testTraceID + `","parent_span_id":"00f067aa0ba902b7"}`,
		`{"TraceID": "` + testTraceID + `", "level": "info"}`,
		"GET /cart?trace_id=" + testTraceID + "&page=2 HTTP/1.1",
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}

func TestPublicIDLookalikeStillRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, tc := range []struct{ line, secret string }{
		// the bare hex, with no key or with one that says nothing
		{"event " + testTraceID + " done", testTraceID},
		{"id=" + testTraceID, testTraceID},
		{"trace_id " + testTraceID, testTraceID},
		// another format under a trace key
		{"trace_id=Xk9mQ2vLpT7wR4nZ", "Xk9mQ2vLpT7wR4nZ"},
		{"trace_id: Xk9mQ2vLpT7wR4nZbY6cD3fG8hJ5sA1e", "Xk9mQ2vLpT7wR4nZbY6cD3fG8hJ5sA1e"},
		{"trace_id=" + testTraceID + "9f3a", testTraceID},
		{"GET /cart?trace_id=Xk9mQ2vLpT7wR4nZbY6c HTTP/1.1", "Xk9mQ2vLpT7wR4nZbY6c"},
		// a known word in front of something that is not its id
		{"event blk_xK9mQ2vLpT7wR4nZ done", "xK9mQ2vLpT7wR4nZ"},
		{"event req-" + testTraceID + " done", testTraceID},
		{"event job_1445144423722_xK9mQ2vLpT done", "xK9mQ2vLpT"},
		// an unknown word in front of a number
		{"event member_38865049064139660 done", "38865049064139660"},
		// a sensitive key wins
		{"auth_request_id=" + testTraceID, testTraceID},
		{"password=blk_-6952295868487656571", "6952295868487656571"},
		{"password blk_-6952295868487656571", "6952295868487656571"},
		{"secret: req-939eb332-c1c1-4e67-99b8-8695f8f1980a", "939eb332"},
		{"GET /cart?trace_id=" + testTraceID + "&token=" + testTraceID + " HTTP/1.1", "token=" + testTraceID},
	} {
		if out := st.ScanAndRedact(tc.line); strings.Contains(out, tc.secret) {
			t.Errorf("kept %q: %s", tc.secret, out)
		}
	}
}

// TestTraceIDCustomRuleWins: a user who hides trace ids with a rule of their
// own keeps them hidden.
func TestTraceIDCustomRuleWins(t *testing.T) {
	cfg := campaignConfig()
	if err := cfg.ApplyCustomRegexes([]CustomRegexConfig{{Pattern: `^[0-9a-f]{32}$`, Name: "TRACE"}}); err != nil {
		t.Fatal(err)
	}
	combined := NewScanner(cfg)
	cfg.CombinedCustomRegex = nil // the rule-by-rule fallback
	for _, st := range []*Scanner{combined, NewScanner(cfg)} {
		for _, line := range []string{"trace_id=" + testTraceID, "GET /cart?trace_id=" + testTraceID + " HTTP/1.1"} {
			if out := st.ScanAndRedact(line); strings.Contains(out, testTraceID) {
				t.Errorf("custom rule ignored: %s", out)
			}
		}
	}
}

func TestIsTraceIDKey(t *testing.T) {
	for key, want := range map[string]bool{
		"trace_id": true, "traceId": true, "TraceID": true, "traceid": true,
		"dd.trace_id": true, "X-B3-SpanId": true, "parent_span_id": true,
		"x-request-id": true, "requestID": true, "req_id": true,
		"id": false, "trace": false, "user_id": false, "trace_id_secret": false,
		"session_id": false, "": false,
	} {
		if got := isTraceIDKey(key); got != want {
			t.Errorf("isTraceIDKey(%q) = %v, want %v", key, got, want)
		}
	}
}
