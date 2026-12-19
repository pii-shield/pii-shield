// Command rules-worker builds the policy module bundled with the example Worker.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pii-shield/pii-shield/v3/pkg/scanner"
)

// Keep this in sync with the operator's remoterules.MaxBytes.
const maxPolicyBytes = 256 << 10

var slug = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62})$`)

type policy struct {
	Body string `json:"body"`
	ETag string `json:"etag"`
}

func buildPolicy(content []byte, revision string) (policy, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(content, &fields); err != nil {
		return policy{}, err
	}
	if fields == nil {
		return policy{}, fmt.Errorf("policy must be a JSON object")
	}
	for name := range fields {
		switch {
		case strings.EqualFold(name, "salt"), strings.EqualFold(name, "fail_policy"):
			return policy{}, fmt.Errorf("%s belongs in the pod spec", name)
		case strings.EqualFold(name, "revision"):
			delete(fields, name)
		}
	}
	fields["revision"], _ = json.Marshal(revision)
	body, err := json.Marshal(fields)
	if err != nil {
		return policy{}, err
	}
	if len(body) > maxPolicyBytes {
		return policy{}, fmt.Errorf("served policy is %d bytes, limit is %d", len(body), maxPolicyBytes)
	}
	if _, _, err := scanner.ParsePolicyJSON(body); err != nil {
		return policy{}, err
	}
	return policy{Body: string(body), ETag: fmt.Sprintf(`"%x"`, sha256.Sum256(body))}, nil
}

func loadPolicies(dir, revision string) (map[string]policy, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	policies := make(map[string]policy)
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".json")
		if !slug.MatchString(name) || !entry.Type().IsRegular() {
			return nil, fmt.Errorf("%s: expected a regular JSON file named for a rule set", entry.Name())
		}
		content, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		doc, err := buildPolicy(content, revision)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		policies[name] = doc
	}
	if len(policies) == 0 {
		return nil, fmt.Errorf("%s contains no JSON policies", dir)
	}
	return policies, nil
}

func generate(args []string, output io.Writer) error {
	if len(args) != 2 || args[1] == "" {
		return fmt.Errorf("usage: rules-worker POLICY_DIRECTORY GIT_REVISION")
	}
	policies, err := loadPolicies(args[0], args[1])
	if err != nil {
		return err
	}
	if _, err := io.WriteString(output, "export default "); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(policies)
}

func run(args []string, output, diagnostics io.Writer) int {
	if err := generate(args, output); err != nil {
		_, _ = fmt.Fprintln(diagnostics, err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
