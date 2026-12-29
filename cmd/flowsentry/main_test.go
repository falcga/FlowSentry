package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"-version"}, &out); code != 0 {
		t.Fatalf("run(-version) = %d, want 0", code)
	}
	if got, want := out.String(), "flowsentry "+version+"\n"; got != want {
		t.Fatalf("run(-version) output = %q, want %q", got, want)
	}
}

func TestRunStartup(t *testing.T) {
	var out bytes.Buffer
	if code := run(nil, &out); code != 0 {
		t.Fatalf("run() = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "каркас запущен") {
		t.Fatalf("run() output = %q, want startup message", out.String())
	}
}

func TestRunUnknownFlag(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"-unknown"}, &out); code != 2 {
		t.Fatalf("run(-unknown) = %d, want 2", code)
	}
}

const testConfigTemplate = `input:
  type: dummy
pipeline:
  window: 1m
  workers: 1
output:
  - type: json
license:
  token: %q
`

func signTestToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	input := header + "." + payload
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func setupLicenseKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(t.TempDir(), "pub.pem")
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FLOWSENTRY_LICENSE_PUBKEY", pubPath)
	return key
}

func writeConfig(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(testConfigTemplate, token)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunWithConfig(t *testing.T) {
	key := setupLicenseKey(t)
	token := signTestToken(t, key, map[string]any{
		"sub":           "test",
		"perpetual":     false,
		"support_until": time.Now().Add(24 * time.Hour).Unix(),
	})
	var out bytes.Buffer
	if code := run([]string{"-config", writeConfig(t, token)}, &out); code != 0 {
		t.Fatalf("run(-config) = %d, output = %q", code, out.String())
	}
	if !strings.Contains(out.String(), "config loaded") || !strings.Contains(out.String(), "pipeline done: 2 flows processed, 2 aggregated") {
		t.Fatalf("run(-config) output = %q", out.String())
	}
	out.Reset()
	if run([]string{"-config", filepath.Join(t.TempDir(), "absent.yaml")}, &out) != 1 {
		t.Fatalf("missing config should return 1, got %q", out.String())
	}
}

func TestRunLicenseExpiredAndInvalid(t *testing.T) {
	key := setupLicenseKey(t)
	expired := signTestToken(t, key, map[string]any{
		"perpetual":     false,
		"support_until": time.Now().Add(-time.Hour).Unix(),
	})
	var out bytes.Buffer
	if code := run([]string{"-config", writeConfig(t, expired)}, &out); code != 0 {
		t.Fatalf("expired license should keep running, code = %d output = %q", code, out.String())
	}
	if !strings.Contains(out.String(), "WARN: Support expired") {
		t.Fatalf("expected warning in output %q", out.String())
	}

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	bad := signTestToken(t, other, map[string]any{"perpetual": true})
	out.Reset()
	if code := run([]string{"-config", writeConfig(t, bad)}, &out); code != 1 {
		t.Fatalf("invalid signature should return 1, got %d output = %q", code, out.String())
	}
}

func TestRunDatasetAnalysis(t *testing.T) {
	dir := t.TempDir()
	dataset := filepath.Join(dir, "dataset.csv")
	data := "id,label,intervals_ms,sizes,bytes_sent,bytes_received\n" +
		"c2,c2,60000|60000|60000|60000|60000|60000,100|100|100|100|100|100,600,600\n"
	if err := os.WriteFile(dataset, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "features.csv")
	var out bytes.Buffer
	if code := run([]string{"-dataset", dataset, "-features", outPath}, &out); code != 0 {
		t.Fatalf("run(-dataset) = %d, output = %q", code, out.String())
	}
	features, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(features), "id,label,jitter,asymmetry,fft_peak,sigma_bytes") || !strings.Contains(string(features), "c2,c2,") {
		t.Fatalf("unexpected features CSV: %q", string(features))
	}
	out.Reset()
	if code := run([]string{"-dataset", dataset}, &out); code != 0 {
		t.Fatalf("run(-dataset stdout) = %d, output = %q", code, out.String())
	}
	if !strings.HasPrefix(out.String(), "id,label,jitter,asymmetry,fft_peak,sigma_bytes") {
		t.Fatalf("expected CSV on stdout, got %q", out.String())
	}
	out.Reset()
	if code := run([]string{"-dataset", filepath.Join(dir, "missing.csv")}, &out); code != 1 {
		t.Fatalf("missing dataset should return 1, got %d", code)
	}
}
