package auth

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSaveCredentials_CreateUpdateAndResolve(t *testing.T) {
	tmpDir := t.TempDir()
	credPath := filepath.Join(tmpDir, ".f5api_credentials")

	// Clear env vars so ResolveCredentials reads from credPath
	t.Setenv("F5_CLIENT_ID", "")
	t.Setenv("F5_CLIENT_SECRET", "")
	t.Setenv("IHEALTH_CLIENT_ID", "")
	t.Setenv("IHEALTH_CLIENT_SECRET", "")
	t.Setenv("F5_CREDENTIALS_FILE", credPath)

	// 1. Initial creation with both MyF5 and iHealth credentials
	opts := SaveOptions{
		Path:                credPath,
		Profile:             "default",
		ClientID:            "myf5-client-001",
		ClientSecret:        []byte("super-secret-myf5"),
		IHealthClientID:     "ihealth-client-001",
		IHealthClientSecret: []byte("super-secret-ihealth"),
	}
	savedPath, secDesc, err := SaveCredentials(opts)
	opts.Zero()
	if err != nil {
		t.Fatalf("SaveCredentials failed: %v", err)
	}
	if savedPath != credPath {
		t.Fatalf("savedPath = %q, want %q", savedPath, credPath)
	}
	if secDesc == "" {
		t.Fatal("expected non-empty security description")
	}

	// Verify file security on current OS
	status, warn, err := InspectCredentialFileSecurity(credPath)
	if err != nil {
		t.Fatalf("InspectCredentialFileSecurity failed: %v", err)
	}
	if warn != "" {
		t.Fatalf("unexpected security warning after SaveCredentials: %q (status=%q)", warn, status)
	}
	if runtime.GOOS != "windows" {
		fi, statErr := os.Stat(credPath)
		if statErr != nil {
			t.Fatalf("stat failed: %v", statErr)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("expected mode 0600, got %04o", fi.Mode().Perm())
		}
	}

	// Verify ResolveCredentials reads back both MyF5 and iHealth pairs accurately
	myf5Creds, err := ResolveCredentials("default")
	if err != nil {
		t.Fatalf("ResolveCredentials(default) failed: %v", err)
	}
	defer myf5Creds.Zero()
	if myf5Creds.ClientID != "myf5-client-001" || myf5Creds.ClientSecret != "super-secret-myf5" {
		t.Fatalf("unexpected MyF5 creds: id=%q", myf5Creds.ClientID)
	}

	ihCreds, err := ResolveCredentialsForService("default", "ihealth")
	if err != nil {
		t.Fatalf("ResolveCredentialsForService(ihealth) failed: %v", err)
	}
	defer ihCreds.Zero()
	if ihCreds.ClientID != "ihealth-client-001" || ihCreds.ClientSecret != "super-secret-ihealth" {
		t.Fatalf("unexpected iHealth creds: id=%q", ihCreds.ClientID)
	}

	// 2. Add a second profile and verify [default] is preserved untouched
	_, _, err = SaveCredentials(SaveOptions{
		Path:         credPath,
		Profile:      "lab",
		ClientID:     "lab-client-999",
		ClientSecret: []byte("lab-secret-999"),
	})
	if err != nil {
		t.Fatalf("SaveCredentials(lab) failed: %v", err)
	}
	labCreds, err := ResolveCredentials("lab")
	if err != nil {
		t.Fatalf("ResolveCredentials(lab) failed: %v", err)
	}
	defer labCreds.Zero()
	if labCreds.ClientID != "lab-client-999" || labCreds.ClientSecret != "lab-secret-999" {
		t.Fatalf("unexpected lab creds: id=%q", labCreds.ClientID)
	}
	// Default profile still intact
	stillDef, err := ResolveCredentials("default")
	if err != nil || stillDef.ClientID != "myf5-client-001" {
		t.Fatalf("expected default profile preserved, got err=%v", err)
	}
	stillDef.Zero()

	// 3. Update only MyF5 creds in [default] and confirm iHealth creds are preserved
	_, _, err = SaveCredentials(SaveOptions{
		Path:         credPath,
		Profile:      "default",
		ClientID:     "myf5-client-002",
		ClientSecret: []byte("rotated-secret"),
	})
	if err != nil {
		t.Fatalf("SaveCredentials(rotate) failed: %v", err)
	}
	rotated, err := ResolveCredentials("default")
	if err != nil || rotated.ClientID != "myf5-client-002" || rotated.ClientSecret != "rotated-secret" {
		t.Fatalf("expected rotated creds, got err=%v", err)
	}
	rotated.Zero()
	ihStill, err := ResolveCredentialsForService("default", "ihealth")
	if err != nil || ihStill.ClientID != "ihealth-client-001" {
		t.Fatalf("expected iHealth creds preserved across rotation, got err=%v", err)
	}
	ihStill.Zero()
}

func TestSaveCredentials_ValidationAndFlatFilePreservation(t *testing.T) {
	tmpDir := t.TempDir()
	flatPath := filepath.Join(tmpDir, "flat.creds")
	initial := "# custom comment\napi_key = keep-me-123\nclient_id = old-id\nclient_secret = old-sec\n"
	if err := os.WriteFile(flatPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}

	_, _, err := SaveCredentials(SaveOptions{
		Path:         flatPath,
		Profile:      "default",
		ClientID:     "new-id",
		ClientSecret: []byte("new-sec"),
	})
	if err != nil {
		t.Fatalf("updating flat file failed: %v", err)
	}
	content, err := os.ReadFile(flatPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(content)
	if !strings.Contains(s, "# custom comment") || !strings.Contains(s, "api_key = keep-me-123") {
		t.Fatalf("expected comments and api_key preserved, got:\n%s", s)
	}
	if !strings.Contains(s, "client_id = new-id") || strings.Contains(s, "old-id") {
		t.Fatalf("expected client_id updated cleanly, got:\n%s", s)
	}

	// Reject incomplete pair
	if _, _, err := SaveCredentials(SaveOptions{Path: flatPath, ClientID: "only-id"}); err == nil {
		t.Fatal("expected error for missing client_secret")
	}
	// Reject newline injection
	if _, _, err := SaveCredentials(SaveOptions{Path: flatPath, ClientID: "bad\nid", ClientSecret: []byte("sec")}); err == nil {
		t.Fatal("expected error for newline injection")
	}
	// Reject bracket injection in profile name
	if _, _, err := SaveCredentials(SaveOptions{Path: flatPath, Profile: "bad]name", ClientID: "id", ClientSecret: []byte("sec")}); err == nil {
		t.Fatal("expected error for bracket in profile name")
	}

	// Reject symlink target (Unix)
	if runtime.GOOS != "windows" {
		sym := filepath.Join(tmpDir, "sym.creds")
		if err := os.Symlink(flatPath, sym); err == nil {
			if _, _, err := SaveCredentials(SaveOptions{Path: sym, ClientID: "id", ClientSecret: []byte("sec")}); err == nil {
				t.Fatal("expected SaveCredentials to reject symlink target")
			}
		}
	}
}
