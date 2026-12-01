package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myf5-cli/pkg/auth"
)

func TestRunDoctorCredentialSetup_MyF5AndIHealth(t *testing.T) {
	tmpDir := t.TempDir()
	credPath := filepath.Join(tmpDir, ".f5api_credentials")

	t.Setenv("F5_CLIENT_ID", "")
	t.Setenv("F5_CLIENT_SECRET", "")
	t.Setenv("IHEALTH_CLIENT_ID", "")
	t.Setenv("IHEALTH_CLIENT_SECRET", "")
	t.Setenv("F5_CREDENTIALS_FILE", credPath)

	input := strings.Join([]string{
		"demo-myf5-id",
		"demo-myf5-secret",
		"y",
		"demo-ihealth-id",
		"demo-ihealth-secret",
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := runDoctorCredentialSetup(strings.NewReader(input), &out, "default", credPath); err != nil {
		t.Fatalf("runDoctorCredentialSetup failed: %v\noutput:\n%s", err, out.String())
	}

	outStr := out.String()
	if !strings.Contains(outStr, "[SAVED]") {
		t.Errorf("expected [SAVED] confirmation in output:\n%s", outStr)
	}
	// Secrets must NEVER be echoed back in output
	if strings.Contains(outStr, "demo-myf5-secret") || strings.Contains(outStr, "demo-ihealth-secret") {
		t.Fatalf("secret leaked in setup output:\n%s", outStr)
	}

	creds, err := auth.ResolveCredentials("default")
	if err != nil {
		t.Fatalf("ResolveCredentials failed after setup: %v", err)
	}
	defer creds.Zero()
	if creds.ClientID != "demo-myf5-id" || creds.ClientSecret != "demo-myf5-secret" {
		t.Fatalf("unexpected MyF5 creds saved: id=%q", creds.ClientID)
	}

	ihCreds, err := auth.ResolveCredentialsForService("default", "ihealth")
	if err != nil {
		t.Fatalf("ResolveCredentialsForService(ihealth) failed after setup: %v", err)
	}
	defer ihCreds.Zero()
	if ihCreds.ClientID != "demo-ihealth-id" || ihCreds.ClientSecret != "demo-ihealth-secret" {
		t.Fatalf("unexpected iHealth creds saved: id=%q", ihCreds.ClientID)
	}
}

func TestRunDoctorCredentialSetup_SkipLeavesFileUntouched(t *testing.T) {
	tmpDir := t.TempDir()
	credPath := filepath.Join(tmpDir, ".f5api_credentials")

	input := "\nn\n"
	var out bytes.Buffer
	if err := runDoctorCredentialSetup(strings.NewReader(input), &out, "default", credPath); err != nil {
		t.Fatalf("unexpected error on skip: %v", err)
	}
	if _, err := os.Stat(credPath); !os.IsNotExist(err) {
		t.Fatalf("expected file not to be created when user skips setup")
	}
}
