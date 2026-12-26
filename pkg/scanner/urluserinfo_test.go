package scanner

import (
	"strings"
	"testing"
)

func TestURLPasswordWithSeparatorHidden(t *testing.T) {
	for _, pw := range []string{
		"win[ter]73", "Winter{ter73", "Win{ter}73kq", "winter}x", "(winter)73",
		"winter,sun73", "winter;sun73", "pa(ss)wo[rd", "Sunshine${X}", "${DB_PASSWORD:-winter73}",
	} {
		for _, frame := range []string{
			"postgres://app:%@db.internal:5432/orders",
			"dsn=postgres://app:%@db.internal/orders retry 1",
			`{"dsn":"postgres://app:%@db.internal/orders"}`,
			"redis://:%@db.internal/0",
		} {
			before, after, _ := strings.Cut(frame, "%")
			out := ScanAndRedact(before + pw + after)
			if !strings.HasPrefix(out, before+"[HIDDEN:") || !strings.Contains(out, "]@db.internal") {
				t.Errorf("%q in %q: %q", pw, frame, out)
			}
		}
	}
	// The query of such a URL is still scanned.
	if out := ScanAndRedact("postgres://app:win{ter@db/orders?token=abc123def456"); strings.Contains(out, "abc123def456") {
		t.Errorf("query parameter shown: %q", out)
	}
}

func TestURLPasswordReferenceKept(t *testing.T) {
	for _, line := range []string{
		"postgres://app:${DB_PASSWORD}@db.example.com/orders",
		"DATABASE_URL=postgres://app:${DB_PASSWORD}@db.example.com/orders",
		"mongodb+srv://${DB_USER}:${DB_PASSWORD}@cluster.example.com/",
		"redis://:${REDIS_PASSWORD}@cache:6379/0",
		"postgres://app:{{ .Values.db.password }}@db.example.com/orders",
		"postgres://{{ .Values.db.user }}:{{.Values.db.password}}@db.example.com/orders",
		`url: "amqp://app:${{ secrets.MQ_PASSWORD }}@mq.example.com/jobs"`,
		`{"dsn":"mysql://app:${DB_PASSWORD}@db.example.com/orders"}`,
	} {
		if out := ScanAndRedact(line); out != line {
			t.Errorf("%q changed: %q", line, out)
		}
	}
}

func TestSeparatorOutsideURLPassword(t *testing.T) {
	for _, line := range []string{
		"see http://db:5432, then http://cache:6379",
		"hosts (http://db:5432),(http://cache:6379)",
		"http://[::1]:8080/health, ok",
		"http://db:main,cache ready",
		"http://db:main,cache",
	} {
		if out := ScanAndRedact(line); out != line {
			t.Errorf("%q changed: %q", line, out)
		}
	}
	// A list of brokers and a mail address after it are no password.
	if out := ScanAndRedact("http://db:5432,mail:lena@example.com"); !strings.HasPrefix(out, "http://db:5432,mail:") {
		t.Errorf("port list hidden: %q", out)
	}
}
