package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestCRLFLinesScannedLikeLF: a file with CRLF line endings reaches
// processLine with a "\r" on every line. The result is the one for the same
// line without it, and the "\r" is written back.
func TestCRLFLinesScannedLikeLF(t *testing.T) {
	lines := []string{
		"TextView: visible is system.charge.show",
		"login ok user password=hunter2",
		"mail bob@example.com",
		"key AKIAIOSFODNN7EXAMPLE",
		`{"password":"winter73"}`,
		"- name: DB_PASSWORD",
		"  value: hunter",
		"",
	}
	run := func(ending string) []string {
		var out bytes.Buffer
		for _, l := range lines {
			processLine(l+ending, false, "open", &out)
		}
		return strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	}
	lf, crlf := run(""), run("\r")
	if len(lf) != len(lines) || len(crlf) != len(lines) {
		t.Fatalf("got %d and %d lines, want %d", len(lf), len(crlf), len(lines))
	}
	for i := range lines {
		if crlf[i] != lf[i]+"\r" {
			t.Errorf("line %q: with CRLF %q, without %q", lines[i], crlf[i], lf[i])
		}
	}
	if lf[0] != lines[0] {
		t.Errorf("a dotted name was changed: %q", lf[0])
	}
	for _, i := range []int{1, 2, 3, 4, 6} {
		if !strings.Contains(crlf[i], "[HIDDEN:") {
			t.Errorf("not hidden: %q", crlf[i])
		}
	}
}

// Audit mode writes the "\r" back and does not count it as a change.
func TestCRLFAuditMode(t *testing.T) {
	auditMode = true
	t.Cleanup(func() { auditMode = false })
	const line = "TextView: visible is system.charge.show\r"
	if got, marker := sanitizeLine(inputLine{text: line}, false, "open"); got != line || marker {
		t.Errorf("got %q, %v", got, marker)
	}
}
