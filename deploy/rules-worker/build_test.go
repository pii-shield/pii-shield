package main

import (
	"strings"
	"testing"
)

func TestBuildPolicyChecksSizeAfterAddingRevision(t *testing.T) {
	const revision = "git-revision"
	wrapper := `{"note":"","revision":"git-revision"}`
	largest := strings.Repeat("x", maxPolicyBytes-len(wrapper))
	for _, tc := range []struct {
		name string
		note string
		ok   bool
	}{
		{"at limit", largest, true},
		{"over limit", largest + "x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := buildPolicy([]byte(`{"note":"`+tc.note+`"}`), revision)
			if tc.ok {
				if err != nil || len(doc.Body) != maxPolicyBytes {
					t.Fatalf("body size = %d, error = %v", len(doc.Body), err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "limit is") {
				t.Fatalf("expected size error, got %v", err)
			}
		})
	}
}

func TestBuildPolicyRejectsInvalidRules(t *testing.T) {
	for _, input := range []string{
		`{"Salt":"example"}`,
		`{"fail_policy":"open"}`,
		`{"sensitive_key_patterns":["["]}`,
	} {
		if _, err := buildPolicy([]byte(input), "git-revision"); err == nil {
			t.Errorf("accepted invalid policy %s", input)
		}
	}
}
