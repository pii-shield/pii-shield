package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
		`{"sensitive_keys":`,
		`null`,
		`{"Salt":"example"}`,
		`{"fail_policy":"open"}`,
		`{"sensitive_key_patterns":["["]}`,
	} {
		if _, err := buildPolicy([]byte(input), "git-revision"); err == nil {
			t.Errorf("accepted invalid policy %s", input)
		}
	}
}

func TestRunGeneratesPolicyModule(t *testing.T) {
	dir := t.TempDir()
	writeTestPolicy(t, dir, "payments.json", `{"REVISION":"old","sensitive_keys":["password"]}`)
	writeTestPolicy(t, dir, "audit.json", `{"sensitive_keys":["token"]}`)
	writeTestPolicy(t, dir, "README.md", "This file is ignored.")
	if err := os.Mkdir(filepath.Join(dir, "ignored.json"), 0700); err != nil {
		t.Fatal(err)
	}

	var output, diagnostics bytes.Buffer
	if status := run([]string{dir, "git-revision"}, &output, &diagnostics); status != 0 {
		t.Fatalf("exit status = %d, diagnostics = %s", status, &diagnostics)
	}
	module, ok := strings.CutPrefix(output.String(), "export default ")
	if !ok {
		t.Fatalf("missing module export in %q", output.String())
	}
	var policies map[string]policy
	if err := json.Unmarshal([]byte(module), &policies); err != nil {
		t.Fatal(err)
	}
	if len(policies) != 2 || policies["audit"].Body != `{"revision":"git-revision","sensitive_keys":["token"]}` {
		t.Fatalf("unexpected policy sets: %#v", policies)
	}
	if got := policies["payments"].Body; got != `{"revision":"git-revision","sensitive_keys":["password"]}` {
		t.Fatalf("payments policy = %s", got)
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	invalidName := t.TempDir()
	writeTestPolicy(t, invalidName, "Bad Name.json", `{}`)
	invalidRules := t.TempDir()
	writeTestPolicy(t, invalidRules, "payments.json", `{"sensitive_keys":[""]}`)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"missing revision", []string{dir}, "usage:"},
		{"empty revision", []string{dir, ""}, "usage:"},
		{"missing directory", []string{filepath.Join(dir, "missing"), "rev"}, "missing"},
		{"empty directory", []string{dir, "rev"}, "contains no JSON policies"},
		{"invalid slug", []string{invalidName, "rev"}, "Bad Name.json: expected a regular JSON file"},
		{"invalid rules", []string{invalidRules, "rev"}, "payments.json: sensitive_keys holds an empty entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			status := run(tc.args, &output, &diagnostics)
			if status != 1 || output.Len() != 0 || !strings.Contains(diagnostics.String(), tc.want) {
				t.Fatalf("exit status = %d, output = %q, diagnostics = %q", status, output.String(), diagnostics.String())
			}
		})
	}
}

func TestRunReportsOutputErrors(t *testing.T) {
	dir := t.TempDir()
	writeTestPolicy(t, dir, "payments.json", `{}`)
	var diagnostics bytes.Buffer
	status := run([]string{dir, "rev"}, failedWriter{}, &diagnostics)
	if status != 1 || !strings.Contains(diagnostics.String(), os.ErrPermission.Error()) {
		t.Fatalf("exit status = %d, diagnostics = %q", status, diagnostics.String())
	}
}

func TestRunReportsUnreadablePolicy(t *testing.T) {
	dir := t.TempDir()
	writeTestPolicy(t, dir, "payments.json", `{}`)
	path := filepath.Join(dir, "payments.json")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); !errors.Is(err, os.ErrPermission) {
		t.Skipf("file permissions did not prevent reading: %v", err)
	}
	var output, diagnostics bytes.Buffer
	status := run([]string{dir, "rev"}, &output, &diagnostics)
	if status != 1 || output.Len() != 0 || !strings.Contains(diagnostics.String(), "payments.json") {
		t.Fatalf("exit status = %d, output = %q, diagnostics = %q", status, output.String(), diagnostics.String())
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) {
	return 0, os.ErrPermission
}

func writeTestPolicy(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
