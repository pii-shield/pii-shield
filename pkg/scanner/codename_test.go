package scanner

import (
	"math/rand"
	"strings"
	"testing"
)

// TestCodeNameNotRedacted: names that a program prints about itself, from
// public Loghub samples (Zookeeper, HealthApp, Hadoop, Android, Mac, syslog).
func TestCodeNameNotRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		"INFO  [WorkerReceiver:QuorumCnxManager$Listener@493] - Received connection request",
		"INFO  [NIOServerCxn.Factory:NIOServerCnxnFactory@197] - Accepted socket connection",
		"INFO  [QuorumPeer:FastLeaderElection@774] - Notification time out: 3200",
		"20171223-22:15:29:606|Step_LSC|30002312|onStandStepChanged 3579",
		"20171223-22:15:29:635|Step_SPUtils|30002312| getTodayTotalDetailSteps",
		"Registering class org.apache.hadoop.mapreduce.v2.app.MRAppMaster$JobEventDispatcher",
		"event org.apache.hadoop.mapreduce.jobhistory.TaskAttemptUnsuccessfulCompletionEvent@7317849d sent",
		"start com.tencent.mm/.plugin.base.stub.WXEntryActivity now",
		"QQ[10018]: FA||Url||taskID dealloc",
		"Jul  1 09:00:55 airbears2-10-142-110-255 kernel: link up",
		"Nov  9 12:01:01 local@tbird-admin1 postfix: ready",
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}

// TestCodeNameLookalikeStillRedacted: values that carry the same separators
// but are not names.
func TestCodeNameLookalikeStillRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, secret := range []string{
		"xK9$mQ2vL@7317849d",             // random runs
		"QuorumCnxManager$xK9mQ2vLpT@49", // a random run inside a name
		"606|Step_LSC|30002312|hT7xQ9vKz2LmW4",
		"Admin@123", // a word or two and a number: a password
		"JohnSmith@123",
		"SummerTime@2024",
		"john@smith-2019",
		"Dragon2023$",
		"ouinsmc|luqgetr|iexulq", // generated groups in one case
		"UTHOEAD$UBPIGQR$ITHKPV",
		"SessionToken$Listener@493", // names a secret
	} {
		if out := st.ScanAndRedact("event " + secret + " done"); strings.Contains(out, secret) {
			t.Errorf("kept %q: %s", secret, out)
		}
	}
	// Next to a sensitive key a name is a value like any other.
	for _, line := range []string{
		"password=QuorumCnxManager$Listener@493",
		"password: QuorumCnxManager$Listener@493",
		"password QuorumCnxManager$Listener@493",
	} {
		if out := st.ScanAndRedact(line); strings.Contains(out, "Listener@493") {
			t.Errorf("kept after a key: %s", out)
		}
	}
}

// TestCodeNameRandomTokens: the rule lets through at most 2 in 1 000 random
// tokens that carry code-name separators.
func TestCodeNameRandomTokens(t *testing.T) {
	st := NewScanner(campaignConfig())
	const (
		lower  = "abcdefghijklmnopqrstuvwxyz"
		upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		digits = "0123456789"
		n      = 5000
	)
	r := rand.New(rand.NewSource(1))
	for _, alphabet := range []string{lower, upper, lower + upper, lower + digits, lower + upper + digits} {
		for _, sep := range []string{"$", "@", "|", "::", "-", "_"} {
			for _, sizes := range [][]int{{8, 8}, {5, 7, 6}, {6, 6, 6, 6}, {12, 4}} {
				kept := 0
				for i := 0; i < n; i++ {
					parts := make([]string, len(sizes))
					for j, size := range sizes {
						b := make([]byte, size)
						for k := range b {
							b[k] = alphabet[r.Intn(len(alphabet))]
						}
						parts[j] = string(b)
					}
					if _, ok := st.codeNameComplexity(strings.Join(parts, sep)); ok {
						kept++
					}
				}
				if kept > n*2/1000 {
					t.Errorf("alphabet %q, separator %q, sizes %v: %d of %d random tokens read as a name", alphabet, sep, sizes, kept, n)
				}
			}
		}
	}
}
