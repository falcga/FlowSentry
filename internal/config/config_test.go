package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validYAML = `
input:
  type: netflow
  listen: ":2055"
pipeline:
  window: 5m
  workers: 4
output:
  - type: syslog
    target: "10.0.0.1:514"
license:
  token: "<JWT>"
`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Input.Type != "netflow" || cfg.Input.Listen != ":2055" {
		t.Fatalf("unexpected input: %+v", cfg.Input)
	}
	if got := time.Duration(cfg.Pipeline.Window); got != 5*time.Minute {
		t.Fatalf("window = %v, want 5m", got)
	}
	if cfg.Pipeline.Workers != 4 {
		t.Fatalf("workers = %d, want 4", cfg.Pipeline.Workers)
	}
	if len(cfg.Output) != 1 || cfg.Output[0].Type != "syslog" {
		t.Fatalf("unexpected output: %+v", cfg.Output)
	}
	if cfg.License.Token != "<JWT>" {
		t.Fatalf("unexpected token: %q", cfg.License.Token)
	}
}

func TestParseMissingSections(t *testing.T) {
	cases := []struct {
		name    string
		omitKey string
	}{
		{"input", "input:"},
		{"pipeline", "pipeline:"},
		{"output", "output:"},
		{"license", "license:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(stripSection(validYAML, tc.omitKey)))
			if err == nil || !strings.Contains(err.Error(), "missing section") {
				t.Fatalf("Parse() error = %v, want missing section", err)
			}
		})
	}
}

func TestParseInvalidValues(t *testing.T) {
	bad := []struct {
		name string
		yaml string
	}{
		{"bad input type", strings.Replace(validYAML, "type: netflow", "type: sflow", 1)},
		{"missing listen", strings.Replace(validYAML, "  listen: \":2055\"\n", "", 1)},
		{"bad duration", strings.Replace(validYAML, "window: 5m", "window: soon", 1)},
		{"zero workers", strings.Replace(validYAML, "workers: 4", "workers: 0", 1)},
		{"bad output type", strings.Replace(validYAML, "type: syslog", "type: smtp", 1)},
		{"missing webhook target", strings.Replace(validYAML, "type: syslog\n    target: \"10.0.0.1:514\"", "type: webhook", 1)},
		{"empty token", strings.Replace(validYAML, "token: \"<JWT>\"", "token: \"\"", 1)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("Parse() expected error for %s", tc.name)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if _, err := Load(filepath.Join(dir, "absent.yaml")); err == nil {
		t.Fatal("Load() expected error for missing file")
	}
}

func stripSection(src, header string) string {
	lines := strings.Split(src, "\n")
	var out []string
	skip := false
	for _, line := range lines {
		if strings.HasPrefix(line, header) && !strings.HasPrefix(line, " ") {
			skip = true
			continue
		}
		if skip && (strings.HasPrefix(line, " ") || line == "") {
			continue
		}
		skip = false
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
