package scanner

import (
	"strings"
	"testing"
)

func TestCodeAfterSensitiveKeyKept(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, line := range []string{
		`api_key=os.environ.get("API_KEY")`,
		`api_key=os.environ["API_KEY"]`,
		`password=os.getenv("DB_PASSWORD")`,
		`token := os.Getenv("API_TOKEN")`,
		`password=System.getenv("DB_PASSWORD");`,
		"token=var.registry_api_token",
		"token = var.registry_api_token",
		"password=self.password,",
		"password = config.db.password",
		"client.login(user=cfg.user, password=cfg.db_password)",
		"token: options.registryAuthToken",
		"api_key: Optional[str] = None",
		"api_key: Option<String>,",
		"password: string;",
	} {
		if out := st.ScanAndRedact(line); out != line {
			t.Errorf("changed:\n  in  %s\n  out %s", line, out)
		}
	}
}

func TestCodeLookalikeStillRedacted(t *testing.T) {
	st := NewScanner(campaignConfig())
	for _, tc := range []struct{ line, secret string }{
		{"password=winter.sunshine", "sunshine"},
		{"password=winter.my_password", "winter"},
		{"password=config.sunshine", "sunshine"},
		{"password=config.password1987", "1987"},
		{"password=config.password12", "password12"},
		{"password=config.my_password!", "my_password"},
		{"password=config.password.hunter2", "hunter2"},
		{"password=config.passwordhunter2", "hunter2"},
		{"password=config.xK9mQ2vLpT_password", "xK9mQ2vLpT"},
		{"password=os.getenv2", "getenv2"},
		{`password=os.getenv("DB_PASSWORD", "hunter2")`, "hunter2"},
		{"password=${DB_PASSWORD:-sunshine}", "sunshine"},
		// quoted text is a value and no code
		{`password="config.my_password"`, "my_password"},
		{`{"password":"config.my_password"}`, "my_password"},
	} {
		if out := st.ScanAndRedact(tc.line); strings.Contains(out, tc.secret) {
			t.Errorf("kept %q: %s", tc.secret, out)
		}
	}
}

func TestCodeValueCustomRuleWins(t *testing.T) {
	cfg := campaignConfig()
	if err := cfg.ApplyCustomRegexes([]CustomRegexConfig{{Pattern: `db_password`, Name: "FIELD"}}); err != nil {
		t.Fatal(err)
	}
	st := NewScanner(cfg)
	for _, line := range []string{"password=config.db_password", "password = config.db_password"} {
		if out := st.ScanAndRedact(line); strings.Contains(out, "db_password") {
			t.Errorf("kept: %s", out)
		}
	}
}
