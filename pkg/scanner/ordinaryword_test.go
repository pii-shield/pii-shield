package scanner

import (
	"strings"
	"testing"
)

// TestOrdinaryWordIsNotASensitiveKey: a key that only contains a sensitive
// word inside an ordinary one does not force its value.
func TestOrdinaryWordIsNotASensitiveKey(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		"input_userauth_request: invalid user webmaster [preauth]",
		"KeychainGetICDPStatus: keychain: -25300",
		"PendingReds:1 ScheduledReds:0 AssignedMaps:10 AssignedReds:1",
		"interactive=true keyguardActive=false",
		"down keycode=4 up",
		"Jul  1 09:02:26 authorMacBook-Pro kernel[0]: AirPort link up",
		"com.android.systemui.statusbar.policy.KeyguardMonitor@712d093 registered",
		"author: Lena",
		`{"keyword": "shoes", "signal": 9, "tests_passed": 12}`,
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}

// TestGluedSecretNameStaysSensitive: names glued from two words, names with a
// second sensitive word and odd letter case count as before.
func TestGluedSecretNameStaysSensitive(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, key := range []string{
		"auth", "key", "pass", "sign", "Auth", "KEY",
		"dbpass", "dbpassword", "authtoken", "apikey", "APIkey", "authkey", "userauth",
		"userAuth", "passcode", "passphrase", "mykey", "keyfile", "signature", "signing_key",
		"authorization", "authentication", "basicauth",
		"aUthor", "kEy", "monKey", "bypAss", // the word is split by its own capitals
		"author_token", "keyword_secret", "keyboard_key", "assigned_pass", "bypassKey",
		"userauth_request_key", "userauth_info",
	} {
		if !st.isSensitiveKey(key) {
			t.Errorf("isSensitiveKey(%q) = false, want true", key)
		}
		if out := st.ScanAndRedact(key + "=hunter2"); strings.Contains(out, "hunter2") {
			t.Errorf("value kept: %s", out)
		}
	}
}

// TestOrdinaryWordListedByUser: a word in the user's own list is sensitive.
func TestOrdinaryWordListedByUser(t *testing.T) {
	cfg := campaignConfig()
	cfg.SensitiveKeys = []string{"key", "author", "keyword_id"}
	st := NewScanner(cfg)
	for key, want := range map[string]bool{
		"author": true, "book_author": true, "keyword_id": true, "keyword": false, "api_key": true,
	} {
		if got := st.isSensitiveKey(key); got != want {
			t.Errorf("isSensitiveKey(%q) = %v, want %v", key, got, want)
		}
	}
}

// TestBlockIDIsNotACard: blk_-4980916519894289629 has a card prefix and
// passes the checksum. The same digits without the block word, and a card
// number after any other word, stay hidden.
func TestBlockIDIsNotACard(t *testing.T) {
	st := NewScanner(campaignConfig())
	const digits = "4980916519894289629"
	if len(FindLuhnSequences(digits)) == 0 {
		t.Fatal("the sample number no longer passes the card checks")
	}
	for _, line := range []string{
		"Received block blk_-" + digits + " of size 67108864",
		"Received block blk_" + digits + " of size 67108864",
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed: %s", out)
		}
	}
	for _, line := range []string{
		"event " + digits + " done",
		"event card_4111111111111111 done",
		"event user_4111111111111111 done",
		"password=blk_" + digits,
	} {
		if out := st.ScanAndRedact(line); strings.Contains(out, digits) || strings.Contains(out, "4111111111111111") {
			t.Errorf("kept: %s", out)
		}
	}
}
