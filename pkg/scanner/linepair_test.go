package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestPairOverTwoLines: the name of a generic pair on one line and its value
// on another. The value is a word that entropy does not hide, so only the
// name can.
func TestPairOverTwoLines(t *testing.T) {
	oldCfg := activeCfg()
	defer UpdateConfig(oldCfg)
	UpdateConfig(campaignConfig())

	for name, in := range map[string]string{
		"kubernetes env":     "env:\n  - name: DB_PASSWORD\n    value: hunter\n",
		"quoted value":       "- name: DB_PASSWORD\n  value: \"hunter\"\n",
		"comment and CRLF":   "- name: DB_PASSWORD # main\r\n  value: hunter\r\n",
		"indented JSON":      "[\n  {\n    \"name\": \"DB_PASSWORD\",\n    \"value\": \"hunter\"\n  }\n]",
		"compact fields":     "{\"name\":\"DB_PASSWORD\",\n \"value\":\"hunter\"}",
		"Python pprint":      "[{'name': 'DB_PASSWORD',\n  'value': 'hunter'}]",
		"Terraform":          "set {\n  name  = \"db.password\"\n  value = \"hunter\"\n}",
		"setting and data":   "setting: password\ndata: hunter",
		"field in between":   "- name: DB_PASSWORD\n  type: string\n  meta:\n    a: b\n  value: hunter",
		"nested plain name":  "- name: DB_PASSWORD\n  from:\n    name: app\n  value: hunter",
		"added in a diff":    "+  - name: DB_PASSWORD\n+    value: hunter",
		"changed in a diff":  "   - name: DB_PASSWORD\n-    value: hunter\n+    value: hunter",
		"after another item": "- name: DB_HOST\n  value: db.local\n- name: DB_PASSWORD\n  value: hunter",
	} {
		out := ScanAndRedactText(in)
		if strings.Contains(out, "hunter") || strings.Count(out, "[HIDDEN:") != strings.Count(in, "hunter") {
			t.Errorf("%s: value not hidden alone:\n%s", name, out)
		}
		// Only the value changed: put back, it gives the input.
		back := out
		for {
			i := strings.Index(back, "[HIDDEN:")
			if i < 0 {
				break
			}
			back = back[:i] + "hunter" + back[i+strings.IndexByte(back[i:], ']')+1:]
		}
		if back != in {
			t.Errorf("%s: text around the value changed:\n in:  %q\n out: %q", name, in, out)
		}
		if again := ScanAndRedactText(out); again != out {
			t.Errorf("%s: second pass changed the text:\n%s\n%s", name, out, again)
		}
	}
}

func TestPairOverTwoLinesKeepsOtherText(t *testing.T) {
	oldCfg := activeCfg()
	defer UpdateConfig(oldCfg)
	UpdateConfig(campaignConfig())

	for name, in := range map[string]string{
		"plain name":             "- name: DB_HOST\n  value: hunter",
		"next item":              "- name: DB_PASSWORD\n- value: hunter",
		"next object":            "{\"name\": \"DB_PASSWORD\"}\n{\"value\": \"hunter\"}",
		"next plain name":        "- name: DB_PASSWORD\n- name: DB_HOST\n  value: hunter",
		"value of a parent":      "  - name: DB_PASSWORD\nvalue: hunter",
		"value of a child":       "- name: DB_PASSWORD\n  valueFrom:\n    value: hunter",
		"after a message":        "name: password\nserver started\nvalue: hunter",
		"after a blank line":     "name: password\n\nvalue: hunter",
		"value used once":        "name: password\nvalue: true\nvalue: hunter",
		"phrase, not a name":     "name: password reset form\nvalue: hunter",
		"reference, not a value": "- name: DB_PASSWORD\n  value: $(DB_PASS)",
		"block header":           "- name: DB_PASSWORD\n  value: |-\n",
		"literal":                "- name: DB_PASSWORD\n  value: \"true\"",
		"secret reference":       "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: app\n      optional: false",
		"unfinished lines":       "\"name\nname\nname:\n- \n\"\n'",
	} {
		if out := ScanAndRedactText(in); out != in {
			t.Errorf("%s: text changed:\n in:  %q\n out: %q", name, in, out)
		}
	}
}

// A bare number under a quoted key gets quotes with its marker, or the JSON
// would not parse.
func TestPairOverTwoLinesKeepsJSONValid(t *testing.T) {
	out := ScanAndRedactText("{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": 7391482\n}")
	if !strings.Contains(out, "\"value\": \"[HIDDEN:") || !json.Valid([]byte(out)) {
		t.Errorf("value kept or JSON broken:\n%s", out)
	}
}

// TestNamedValueOnPlainLine: the function is exported, so it also gets lines
// that PairFollower would not report.
func TestNamedValueOnPlainLine(t *testing.T) {
	for _, in := range []string{"", "   ", "server started", "\"value"} {
		if out := ScanAndRedactNamedValue(in); out != in {
			t.Errorf("ScanAndRedactNamedValue(%q) = %q", in, out)
		}
	}
	// Bytes that are not UTF-8 are replaced in the key as anywhere else.
	if out := ScanAndRedactNamedValue("\"\xff\": hunter"); !strings.HasPrefix(out, "\"\uFFFD\": [HIDDEN:") {
		t.Errorf("invalid key: %q", out)
	}
}
