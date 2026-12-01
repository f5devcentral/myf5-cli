package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myf5-cli/pkg/bigip"
	"myf5-cli/pkg/cases"
	"myf5-cli/pkg/f5os"
)

func TestDetectSystemTimezone(t *testing.T) {
	tz := detectSystemTimezone()
	if !strings.HasPrefix(tz, "(GMT ") {
		t.Errorf("expected timezone starting with '(GMT ', got %q", tz)
	}
}

func TestRunCaseWizard_DryRunFlow(t *testing.T) {
	// Simulated inputs for the wizard steps:
	// Step 1: Option 3 (skip auto-detect)
	// Step 2: Product Family (accept default BIG-IP)
	//         Product (accept default BIG-IP LTM)
	//         Version (accept default 17.5.1)
	//         Serial Number ("test-serial-12345")
	// Step 3: Priority (4)
	//         Reason (1 - General Problem)
	//         Subject ("BGP peer session flapping")
	//         Description ("Detailed logs and core dump captured")
	// Step 4: Email ("user@example.com")
	//         Contact Method (Email)
	//         Timezone (default)
	//         Hostname ("bigip-edge.corp.net")
	//         Ticket Ref ("INC-9999")
	// Step 5: Action (d - dry run)
	//         Submit after dry run? (n - no)
	inputLines := []string{
		"3",                                    // Step 1: skip auto-detect
		"",                                     // Step 2: Product family (default)
		"",                                     // Product (default)
		"",                                     // Version (default)
		"test-serial-12345",                    // Serial number
		"4",                                    // Step 3: Priority 4
		"1",                                    // Reason 1
		"BGP peer session flapping",            // Subject
		"Detailed logs and core dump captured", // Description
		"user@example.com",                     // Step 4: Email
		"",                                     // Contact Method (default)
		"",                                     // Timezone (default)
		"bigip-edge.corp.net",                  // Hostname
		"INC-9999",                             // Ticket Ref
		"d",                                    // Step 5: Dry Run
		"n",                                    // Submit now? No
	}

	input := strings.Join(inputLines, "\n") + "\n"
	in := strings.NewReader(input)
	var out bytes.Buffer

	err := RunCaseWizard(context.Background(), in, &out, nil)
	if err != nil {
		t.Fatalf("wizard returned unexpected error: %v", err)
	}

	outStr := out.String()
	if !strings.Contains(outStr, "MyF5 Support Case Wizard") {
		t.Errorf("expected wizard header in output")
	}
	if !strings.Contains(outStr, "Executing Dry Run validation...") {
		t.Errorf("expected dry run execution message in output")
	}
	if !strings.Contains(outStr, "All required fields present and valid.") {
		t.Errorf("expected required fields validation confirmation")
	}
	if !strings.Contains(outStr, "Dry run complete. No case was created.") {
		t.Errorf("expected safe exit message")
	}
}

func TestRunCaseWizard_CancelFlow(t *testing.T) {
	inputLines := []string{
		"3",                           // Step 1: skip auto-detect
		"",                            // Step 2: Product family (default)
		"",                            // Product (default)
		"",                            // Version (default)
		"sn-999999",                   // Serial number
		"4",                           // Step 3: Priority 4
		"1",                           // Reason 1
		"Config sync failed",          // Subject
		"Error during tmsh mcpd sync", // Description
		"admin@example.com",           // Step 4: Email
		"",                            // Contact Method (default)
		"",                            // Timezone (default)
		"",                            // Hostname
		"",                            // Ticket Ref
		"c",                           // Step 5: Cancel
	}

	input := strings.Join(inputLines, "\n") + "\n"
	in := strings.NewReader(input)
	var out bytes.Buffer

	err := RunCaseWizard(context.Background(), in, &out, nil)
	if err != nil {
		t.Fatalf("wizard returned unexpected error: %v", err)
	}

	outStr := out.String()
	if !strings.Contains(outStr, "Case creation cancelled. No case was created.") {
		t.Errorf("expected cancellation message, got:\n%s", outStr)
	}
}

func TestRunCaseWizard_NGINXSubscriptionFlow(t *testing.T) {
	inputLines := []string{
		"3",                       // Step 1: skip auto-detect
		"NGINX",                   // Step 2: Product family
		"NGINX Plus",              // Product
		"R32",                     // Version
		"A-S00038458",             // Subscription ID
		"2",                       // Step 3: Priority 2 (Site At Risk)
		"3",                       // Reason 3 (Software Bug)
		"HTTP/3 panic on reload",  // Subject
		"",                        // Description (reuse subject)
		"nginx-admin@example.com", // Step 4: Email
		"",                        // Contact Method (default)
		"",                        // Timezone (default)
		"ingress-1.prod",          // Hostname
		"",                        // Ticket Ref
		"d",                       // Step 5: Dry Run
		"n",                       // Submit now? No
	}

	input := strings.Join(inputLines, "\n") + "\n"
	in := strings.NewReader(input)
	var out bytes.Buffer

	err := RunCaseWizard(context.Background(), in, &out, nil)
	if err != nil {
		t.Fatalf("wizard returned unexpected error: %v", err)
	}

	outStr := out.String()
	if !strings.Contains(outStr, "\"subscriptionId\": \"A-S00038458\"") {
		t.Errorf("expected subscriptionId in dry run payload, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "\"productFamily\": \"NGINX\"") {
		t.Errorf("expected productFamily NGINX in dry run payload, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "All required fields present and valid.") {
		t.Errorf("expected payload validation confirmation")
	}
}

func TestRunCaseWizard_ReviewEditFieldFlow(t *testing.T) {
	inputLines := []string{
		"3",                                    // Step 1: skip auto-detect
		"",                                     // Step 2: Product family (default)
		"",                                     // Product (default)
		"",                                     // Version (default)
		"test-serial-12345",                    // Serial number
		"4",                                    // Step 3: Priority 4
		"1",                                    // Reason 1
		"Initial typo subject",                 // Subject (accidental typo)
		"Detailed logs and core dump captured", // Description
		"user@example.com",                     // Step 4: Email
		"",                                     // Contact Method (default)
		"",                                     // Timezone (default)
		"bigip-edge.corp.net",                  // Hostname
		"INC-9999",                             // Ticket Ref
		"p",                                    // Step 5: Preview description
		"",                                     // Enter to return from preview
		"7",                                    // Step 5: Direct edit field 7 (Subject)
		"Corrected BGP flapping subject",       // New Subject value
		"d",                                    // Step 5: Dry Run
		"n",                                    // Submit now? No
	}

	input := strings.Join(inputLines, "\n") + "\n"
	in := strings.NewReader(input)
	var out bytes.Buffer

	err := RunCaseWizard(context.Background(), in, &out, nil)
	if err != nil {
		t.Fatalf("wizard returned unexpected error: %v", err)
	}

	outStr := out.String()
	if !strings.Contains(outStr, "Corrected BGP flapping subject") {
		t.Errorf("expected updated subject in output, got:\n%s", outStr)
	}
	if strings.Contains(outStr, "\"subject\": \"Initial typo subject\"") {
		t.Errorf("found old typo subject in dry run payload, should have been replaced")
	}
}

func TestRunCaseWizard_MultilineDescriptionFlow(t *testing.T) {
	inputLines := []string{
		"3",                                 // Step 1: skip auto-detect
		"",                                  // Step 2: Product family (default)
		"",                                  // Product (default)
		"",                                  // Version (default)
		"test-serial-12345",                 // Serial number
		"4",                                 // Step 3: Priority 4
		"1",                                 // Reason 1
		"HA Failover issue",                 // Subject
		":m",                                // Description: enter multiline mode
		"Line 1: High CPU observed on TMM0", // Multiline line 1
		"Line 2: Cluster state degraded to Standby", // Multiline line 2
		".",                // Multiline terminator
		"user@example.com", // Step 4: Email
		"",                 // Contact Method (default)
		"",                 // Timezone (default)
		"",                 // Hostname
		"",                 // Ticket Ref
		"d",                // Step 5: Dry Run
		"n",                // Submit now? No
	}

	input := strings.Join(inputLines, "\n") + "\n"
	in := strings.NewReader(input)
	var out bytes.Buffer

	err := RunCaseWizard(context.Background(), in, &out, nil)
	if err != nil {
		t.Fatalf("wizard returned unexpected error: %v", err)
	}

	outStr := out.String()
	if !strings.Contains(outStr, "Line 1: High CPU observed on TMM0") || !strings.Contains(outStr, "Line 2: Cluster state degraded to Standby") {
		t.Errorf("expected multiline description in payload, got:\n%s", outStr)
	}
}

func TestPromptMultilineBuffer_Commands(t *testing.T) {
	inputLines := []string{
		"First line",
		"Mistake line",
		":p",
		":u",
		"Replaced second line",
		":done",
	}
	input := strings.Join(inputLines, "\n") + "\n"
	in := bufio.NewReader(strings.NewReader(input))
	var out bytes.Buffer

	result, err := promptMultilineBuffer(in, &out, "Test Notes", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expected := "First line\nReplaced second line"
	if result != expected {
		t.Errorf("got %q, want %q", result, expected)
	}
	outStr := out.String()
	if !strings.Contains(outStr, "[undo] Removed line 2") {
		t.Errorf("expected undo output in %s", outStr)
	}
	if !strings.Contains(outStr, "Current Buffer (2 line(s))") {
		t.Errorf("expected show/preview output in %s", outStr)
	}
}

func TestPromptMultilineBuffer_ClearAndCancel(t *testing.T) {
	// Test :c (clear)
	inputLines := []string{
		"Line to be cleared",
		":c",
		"Fresh line after clear",
		".",
	}
	in := bufio.NewReader(strings.NewReader(strings.Join(inputLines, "\n") + "\n"))
	var out bytes.Buffer
	result, err := promptMultilineBuffer(in, &out, "Test Notes", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result != "Fresh line after clear" {
		t.Errorf("got %q, want 'Fresh line after clear'", result)
	}

	// Test :b (back / cancel)
	inBack := bufio.NewReader(strings.NewReader(":b\n"))
	var outBack bytes.Buffer
	_, err = promptMultilineBuffer(inBack, &outBack, "Test Notes", "")
	if !errors.Is(err, ErrWizardBack) {
		t.Errorf("expected ErrWizardBack, got %v", err)
	}
}

func TestRunCaseWizard_StepBackNavigation(t *testing.T) {
	// Tests bi-directional field and step navigation:
	// Step 1: Skip (3)
	// Step 2: Accept defaults, enter serial
	// Step 3: Enter Priority (4), Reason (1), Subject ("Initial subject"),
	//         at Description prompt type ":b" to backtrack to Subject!
	//         at Subject prompt enter "Corrected subject",
	//         at Description prompt enter "Valid description"
	// Step 4: at Email prompt type ":b" to backtrack across steps back to Step 3 Description!
	// Step 3: at Description prompt enter "Final revised description"
	// Step 4: enter Email ("testuser@example.com"), accept defaults for rest
	// Step 5: at review prompt type "b" to backtrack to Step 4!
	// Step 4: accept defaults
	// Step 5: Dry Run ("d"), then exit without submitting ("n")
	inputLines := []string{
		"3",                         // Step 1: skip auto-detect
		"",                          // Step 2: Product family (default)
		"",                          // Product (default)
		"",                          // Version (default)
		"test-serial-nav",           // Serial number
		"4",                         // Step 3: Priority 4
		"1",                         // Reason 1
		"Initial subject",           // Subject
		":b",                        // Description: backtrack to Subject!
		"Corrected subject",         // Subject (corrected)
		"Valid description",         // Description
		":b",                        // Step 4: Email prompt: backtrack to Step 3 Description!
		"Final revised description", // Description (final revised)
		"testuser@example.com",      // Step 4: Email
		"",                          // Contact Method (default)
		"",                          // Timezone (default)
		"",                          // Hostname (default)
		"",                          // Ticket Ref (default)
		"b",                         // Step 5: backtrack to Step 4!
		"",                          // Step 4: Email (keep default testuser@example.com)
		"",                          // Contact Method (default)
		"",                          // Timezone (default)
		"",                          // Hostname (default)
		"",                          // Ticket Ref (default)
		"d",                         // Step 5: Dry Run
		"n",                         // Submit now? No
	}

	input := strings.Join(inputLines, "\n") + "\n"
	in := strings.NewReader(input)
	var out bytes.Buffer

	err := RunCaseWizard(context.Background(), in, &out, nil)
	if err != nil {
		t.Fatalf("wizard returned unexpected error: %v", err)
	}

	outStr := out.String()
	if !strings.Contains(outStr, "\"subject\": \"Corrected subject\"") {
		t.Errorf("expected corrected subject in dry run payload, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "\"description\": \"Final revised description\"") {
		t.Errorf("expected final revised description in dry run payload, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "\"caseOwnerEmail\": \"testuser@example.com\"") {
		t.Errorf("expected email in dry run payload, got:\n%s", outStr)
	}
	if strings.Contains(outStr, "\"subject\": \"Initial subject\"") {
		t.Errorf("found discarded initial subject in dry run payload")
	}
}

func TestRunCaseWizard_LifecycleWarnings(t *testing.T) {
	inputLines := []string{
		"3",                          // Step 1: skip auto-detect
		"BIG-IP",                     // Step 2: Product family
		"BIG-IP 2000s",               // Product (legacy hardware EOL)
		"15.1.8",                     // Version (TMOS 15.1.x EOL)
		"test-serial-eol",            // Serial number
		"4",                          // Step 3: Priority 4
		"1",                          // Reason 1
		"Testing EOL warnings",       // Subject
		"Verification of EOL banner", // Description
		"testuser@example.com",       // Step 4: Email
		"",                           // Contact Method (default)
		"",                           // Timezone (default)
		"",                           // Hostname
		"",                           // Ticket Ref
		"d",                          // Step 5: Dry Run
		"n",                          // Submit now? No
	}

	input := strings.Join(inputLines, "\n") + "\n"
	in := strings.NewReader(input)
	var out bytes.Buffer

	err := RunCaseWizard(context.Background(), in, &out, nil)
	if err != nil {
		t.Fatalf("wizard returned unexpected error: %v", err)
	}

	outStr := out.String()
	if !strings.Contains(outStr, "TMOS version 15.1.8 reached End of Life") {
		t.Errorf("expected TMOS EOL warning in wizard output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "Hardware platform BIG-IP 2000s reached End of Life") {
		t.Errorf("expected hardware EOL warning in wizard output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "⚠️  LIFECYCLE WARNING:") {
		t.Errorf("expected LIFECYCLE WARNING header in review confirmation, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "F5 Support may provide limited assistance for EOL releases") {
		t.Errorf("expected EOL limited assistance notice in review confirmation, got:\n%s", outStr)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newMockSchemaCasesClient(t *testing.T) *cases.Client {
	t.Helper()
	metaPayload := map[string]interface{}{
		"data": map[string]interface{}{
			"prodFamilies": []interface{}{
				map[string]interface{}{
					"name": "BIG-IP",
					"products": []interface{}{
						map[string]interface{}{
							"name":     "BIG-IP LTM",
							"versions": []interface{}{"17.5.1", "17.1.1"},
						},
						map[string]interface{}{
							"name":     "F5OS",
							"versions": []interface{}{"2.0.0", "1.8.2"},
						},
						map[string]interface{}{
							"name":     "BIG-IQ",
							"versions": []interface{}{"8.4.0"},
						},
					},
				},
			},
			"priorities": []interface{}{
				cases.PrioritySiteDown,
				cases.PrioritySiteAtRisk,
				cases.PriorityPerformanceDegraded,
				cases.PriorityGeneralAssistance,
			},
			"reasonsForContact":       []interface{}{"Account Related", "General Problem", "Security Related"},
			"preferredContactMethods": []interface{}{"Email", "Mobile", "Phone"},
			"timeZones":               []interface{}{"(GMT -5:00) EST - Eastern Standard Time", "(GMT 0:00) Greenwich Mean Time"},
		},
	}
	raw, err := json.Marshal(metaPayload)
	if err != nil {
		t.Fatal(err)
	}
	return &cases.Client{
		BaseFQDN: "support.apis.f5.com",
		Token:    "test-token",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       nopReadCloser(bytes.NewReader(raw)),
				}, nil
			}),
		},
	}
}

type nopCloserReader struct{ *bytes.Reader }

func (nopCloserReader) Close() error { return nil }

func nopReadCloser(r *bytes.Reader) nopCloserReader { return nopCloserReader{r} }

func TestRunCaseWizard_LiveAuthPromptSSHKeyAndNoInvalidPlatformDefault(t *testing.T) {
	origBIGIP := wizardFetchBIGIPInfo
	defer func() { wizardFetchBIGIPInfo = origBIGIP }()

	tmpKey := filepath.Join(t.TempDir(), "test_id_ed25519")
	if err := os.WriteFile(tmpKey, []byte("dummy-key"), 0600); err != nil {
		t.Fatal(err)
	}

	var gotKeyPath, gotMethod string
	wizardFetchBIGIPInfo = func(ctx context.Context, host, user string, pwBytes []byte, keyPath, knownHosts, method string) (*bigip.SystemInfo, error) {
		gotKeyPath = keyPath
		gotMethod = method
		// Simulate BIG-IP VE with Platform "Z100" and an unlisted version "16.1.3.4"
		return &bigip.SystemInfo{
			Product:            "BIG-IP",
			Platform:           "Z100",
			Version:            "16.1.3.4",
			RegistrationKey:    "ABCDE-FGHIJ-KLMNO-PQRST-UVWXYZ1",
			Hostname:           "ve-lab.example.local",
			ProvisionedModules: map[string]string{"ltm": "nominal"},
		}, nil
	}

	inputLines := []string{
		"1",                           // Step 1: live appliance
		"1",                           // Platform: BIG-IP / BIG-IQ
		"10.0.0.10",                   // Host
		"admin",                       // Username
		"2",                           // Auth method: SSH private key
		tmpKey,                        // SSH key path
		"",                            // Step 2: Product Family (default BIG-IP from schema)
		"",                            // Product (default BIG-IP LTM — NEVER BIG-IP Z100!)
		"17.5.1",                      // Version (unlisted 16.1.3.4 was cleared, so user must supply valid version)
		"",                            // Serial Number (default from auto-detect)
		"4",                           // Step 3: Priority
		"2",                           // Reason (General Problem)
		"VE health check issue",       // Subject
		"Observed pool member toggle", // Description
		"ops@example.com",             // Step 4: Email
		"",                            // Contact Method (Email)
		"",                            // Timezone (matched from schema)
		"",                            // Hostname (default)
		"",                            // Ticket Ref
		"d",                           // Step 5: Dry Run
		"n",                           // Do not submit
	}

	var out bytes.Buffer
	err := RunCaseWizard(context.Background(), strings.NewReader(strings.Join(inputLines, "\n")+"\n"), &out, newMockSchemaCasesClient(t))
	if err != nil {
		t.Fatalf("wizard failed: %v\noutput:\n%s", err, out.String())
	}

	if gotMethod != "ssh" || gotKeyPath != tmpKey {
		t.Fatalf("expected SSH key auth (method=ssh, key=%s), got method=%q key=%q", tmpKey, gotMethod, gotKeyPath)
	}
	outStr := out.String()
	if strings.Contains(outStr, "BIG-IP Z100") {
		t.Fatalf("wizard must NEVER suggest non-schema platform 'BIG-IP Z100', got:\n%s", outStr)
	}
	if strings.Contains(outStr, "[16.1.3.4]") {
		t.Fatalf("wizard must NOT offer unlisted version default [16.1.3.4], got:\n%s", outStr)
	}
	if !strings.Contains(outStr, `"product": "BIG-IP LTM"`) {
		t.Errorf("expected schema-valid product 'BIG-IP LTM' in payload, got:\n%s", outStr)
	}
}

func TestRunCaseWizard_LiveF5OSPasswordAutoDetect(t *testing.T) {
	origF5OS := wizardFetchF5OSInfo
	defer func() { wizardFetchF5OSInfo = origF5OS }()

	var gotUser, gotPin, gotPW string
	wizardFetchF5OSInfo = func(ctx context.Context, host, user string, pwBytes []byte, keyPath, knownHosts, tlsPin, caCert, method string, insecure bool) (*f5os.SystemInfo, error) {
		gotUser = user
		gotPin = tlsPin
		gotPW = string(pwBytes)
		return &f5os.SystemInfo{
			Role:                f5os.RoleVELOSPartition,
			ServiceVersion:      "1.8.2-28311",
			BladeOSVersion:      "1.8.2-28311",
			PartitionName:       "newPartition",
			ChassisSerialNumber: "f5-velos-sn123",
		}, nil
	}

	inputLines := []string{
		"1",                        // Step 1: live appliance
		"2",                        // Platform: F5OS
		"10.154.54.60",             // Host
		"admin",                    // Username
		"1",                        // Auth method: Password
		"labpass123",               // Password
		"sha256:abcd",              // Optional TLS pin
		"",                         // Step 2: Product Family (BIG-IP)
		"",                         // Product (F5OS)
		"",                         // Version (1.8.2 — stripped build suffix, in schema!)
		"",                         // Serial (f5-velos-sn123)
		"4",                        // Priority
		"2",                        // Reason
		"VELOS partition alarm",    // Subject
		"Fan module speed warning", // Description
		"netops@example.com",       // Email
		"",                         // Contact Method
		"",                         // Timezone
		"",                         // Hostname (newPartition)
		"",                         // Ticket Ref
		"d",                        // Dry Run
		"n",                        // Exit
	}

	var out bytes.Buffer
	err := RunCaseWizard(context.Background(), strings.NewReader(strings.Join(inputLines, "\n")+"\n"), &out, newMockSchemaCasesClient(t))
	if err != nil {
		t.Fatalf("F5OS wizard failed: %v\noutput:\n%s", err, out.String())
	}

	if gotUser != "admin" || gotPW != "labpass123" || gotPin != "sha256:abcd" {
		t.Fatalf("unexpected F5OS auth params: user=%q pw=%q pin=%q", gotUser, gotPW, gotPin)
	}
	outStr := out.String()
	if !strings.Contains(outStr, `"productFamily": "BIG-IP"`) || !strings.Contains(outStr, `"product": "F5OS"`) || !strings.Contains(outStr, `"version": "1.8.2"`) {
		t.Errorf("expected schema-valid F5OS payload fields, got:\n%s", outStr)
	}
}
