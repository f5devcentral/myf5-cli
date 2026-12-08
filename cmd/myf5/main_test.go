package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myf5-cli/pkg/cases"
	"myf5-cli/pkg/client"
	"myf5-cli/pkg/downloads"
)

func TestVersion(t *testing.T) {
	if Version != "1.2.0" {
		t.Errorf("expected Version to be '1.2.0', got %s", Version)
	}
}

// The top-level usage text promises `myf5 <command> --help` works. These pin
// that promise: every command either has its arguments blanked so its handler
// prints usage, or is on the short list that inspects the flag itself.
func TestNormalizeHelpArgs(t *testing.T) {
	// Commands whose handlers print usage when called with no arguments.
	blanked := []string{"downloads", "cases", "ihealth", "bigip", "bigiq", "f5os", "push", "pull", "geoip"}
	for _, cmd := range blanked {
		for _, flag := range []string{"--help", "-h", "help"} {
			if got := normalizeHelpArgs(cmd, []string{flag}); got != nil {
				t.Errorf("normalizeHelpArgs(%q, [%q]) = %v, want nil so the handler prints usage", cmd, flag, got)
			}
		}
	}

	// doctor runs its audit on a bare invocation, and wizard starts interactive mode,
	// so blanking their arguments would make --help perform an action instead of printing help.
	for _, cmd := range []string{"doctor", "wizard"} {
		got := normalizeHelpArgs(cmd, []string{"--help"})
		if len(got) != 1 || got[0] != "--help" {
			t.Errorf("normalizeHelpArgs(%q, [--help]) = %v, want the flag preserved for the handler to see", cmd, got)
		}
	}

	// Real arguments must never be mistaken for a help request.
	args := []string{"list"}
	if got := normalizeHelpArgs("cases", args); len(got) != 1 || got[0] != "list" {
		t.Errorf("normalizeHelpArgs passed through %v as %v", args, got)
	}
	// A help flag alongside other arguments is not a bare help request.
	multi := []string{"upload", "--help"}
	if got := normalizeHelpArgs("ihealth", multi); len(got) != 2 {
		t.Errorf("normalizeHelpArgs(%v) = %v, want it left alone", multi, got)
	}
}

// CreateCase must reject an incomplete payload locally. The API's own message
// names three fields regardless of what is actually missing, and is phrased
// for BIG-IP even when another family was sent, so local validation is what
// gives the user an accurate list — and it costs nothing against a
// 10-requests-per-minute rate limit.
func TestCaseCreateRequiredFields(t *testing.T) {
	required := cases.RequiredCreateFields()
	if len(required) == 0 {
		t.Fatal("RequiredCreateFields returned nothing")
	}

	// The entitlement identifier is NOT in the fixed list, because which one
	// the API demands depends on the product family.
	for _, f := range required {
		if f == "serialNumber" || f == "subscriptionId" {
			t.Errorf("%q must not be in the fixed required list: the identifier is family-dependent, so a fixed entry would demand a serial from NGINX", f)
		}
	}

	// The returned slice must be a copy; mutating it must not affect the next
	// caller's validation.
	required[0] = "mutated"
	if cases.RequiredCreateFields()[0] == "mutated" {
		t.Error("RequiredCreateFields leaked its backing array")
	}
}

// TestEntitlementFieldPerFamily verifies that each product family maps to the
// entitlement identifier required by the MyF5 Support Case API (`serialNumber`
// for BIG-IP/F5OS and `subscriptionId` for NGINX/Aspen Mesh).
func TestEntitlementFieldPerFamily(t *testing.T) {
	cases_ := map[string]string{
		"BIG-IP":     "serialNumber",
		"F5OS":       "serialNumber",
		"NGINX":      "subscriptionId",
		"Aspen Mesh": "subscriptionId",
		// An unknown family falls back to the most common case rather than
		// skipping the check entirely.
		"Something New": "serialNumber",
	}
	for family, want := range cases_ {
		if got := cases.EntitlementFieldFor(family); got != want {
			t.Errorf("EntitlementFieldFor(%q) = %q, want %q", family, got, want)
		}
	}
}

func TestGetSystemInfoTarget_QKViewFile(t *testing.T) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	files := map[string]string{
		"VERSION":              "Product: BIG-IP\nVersion: 17.5.1\nBuild: 0.0.1\nEdition: Final\n",
		"config/bigip.license": "Registration Key : TEST-REG-KEY-12345\nSerial Number : test-serial-999\n",
	}
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0600,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader failed: %v", err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("Close tar failed: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("Close gzip failed: %v", err)
	}

	tmpFile := filepath.Join(t.TempDir(), "test.qkview")
	if err := os.WriteFile(tmpFile, buf.Bytes(), 0600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	info := getSystemInfoTarget(context.Background(), tmpFile, "BIG-IP", "", 0, "", "auto", "", "")
	if info == nil {
		t.Fatal("getSystemInfoTarget returned nil")
	}
	if info.Product != "BIG-IP" {
		t.Errorf("Product = %q; want BIG-IP", info.Product)
	}
	if info.Version != "17.5.1" {
		t.Errorf("Version = %q; want 17.5.1", info.Version)
	}
	if info.PreferredSerialNumber() != "test-serial-999" {
		t.Errorf("PreferredSerialNumber = %q; want test-serial-999", info.PreferredSerialNumber())
	}
}

func runWithExitCapture(fn func()) (exitCode int, exited bool) {
	prevExit := exitFunc
	defer func() {
		exitFunc = prevExit
		if r := recover(); r != nil {
			if ep, ok := r.(exitPanic); ok {
				exitCode = ep.code
				exited = true
			} else {
				panic(r)
			}
		}
	}()
	exitFunc = func(code int) {
		panic(exitPanic{code: code})
	}
	fn()
	return 0, false
}

func TestExecuteSubcommand_GeoIPUsage(t *testing.T) {
	code, exited := runWithExitCapture(func() {
		executeSubcommand(context.Background(), "geoip", []string{})
	})
	if !exited || code != 1 {
		t.Errorf("expected exit code 1 for empty geoip args, got code=%d exited=%v", code, exited)
	}

	code, exited = runWithExitCapture(func() {
		executeSubcommand(context.Background(), "bigiq", []string{"geoip", "192.0.2.1", "file.zip"})
	})
	if !exited || code != 1 {
		t.Errorf("expected exit code 1 for bigiq geoip rejection, got code=%d exited=%v", code, exited)
	}
}

func TestCaseComment_Usage(t *testing.T) {
	code, exited := runWithExitCapture(func() {
		handleCases(context.Background(), []string{"comment"})
	})
	if !exited || code != 1 {
		t.Errorf("expected exit code 1 for comment without args, got code=%d exited=%v", code, exited)
	}
}

func TestCaseCreate_NoArgsNonTTY(t *testing.T) {
	code, exited := runWithExitCapture(func() {
		handleCaseCreate(context.Background(), nil, []string{})
	})
	if !exited || code != 1 {
		t.Errorf("expected exit code 1 for case create without args, got code=%d exited=%v", code, exited)
	}
}

func TestCaseCreate_LifecycleWarnings(t *testing.T) {
	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("failed to create pipe: %v", err)
	}
	os.Stderr = w

	args := []string{
		"--dry-run",
		"--family", "BIG-IP",
		"--product", "BIG-IP 2000s",
		"--version", "15.1.8",
		"--serial", "test-serial-12345",
		"--priority", "4",
		"--reason", "General Problem",
		"--subject", "Testing EOL",
		"--description", "EOL description",
		"--email", "user@example.com",
		"--timezone", "(GMT -05:00) EST",
	}

	handleCaseCreate(context.Background(), nil, args)

	w.Close()
	os.Stderr = origStderr

	var buf bytes.Buffer
	io.Copy(&buf, r)
	errOutput := buf.String()

	if !strings.Contains(errOutput, "[WARNING] TMOS version 15.1.8 reached End of Life") {
		t.Errorf("expected TMOS EOL warning in stderr, got: %q", errOutput)
	}
	if !strings.Contains(errOutput, "[WARNING] Hardware platform BIG-IP 2000s reached End of Life") {
		t.Errorf("expected Hardware EOL warning in stderr, got: %q", errOutput)
	}
	if !strings.Contains(errOutput, "Software Rec:") {
		t.Errorf("expected Software Rec in stderr, got: %q", errOutput)
	}
	if strings.Contains(errOutput, "Hardware Rec:") {
		t.Errorf("expected no Hardware Rec in stderr, got: %q", errOutput)
	}
}

func TestResolveApplianceCreds_HostBinding(t *testing.T) {
	// Setup env
	os.Setenv("BIGIP_HOST", "10.0.0.1")
	os.Setenv("BIGIP_PASSWORD", "secret1")
	os.Setenv("BIGIQ_HOST", "10.0.0.2")
	os.Setenv("BIGIQ_PASSWORD", "secret2")

	defer func() {
		os.Unsetenv("BIGIP_HOST")
		os.Unsetenv("BIGIP_PASSWORD")
		os.Unsetenv("BIGIQ_HOST")
		os.Unsetenv("BIGIQ_PASSWORD")
	}()

	// 1. Target exactly matches BIGIP_HOST
	creds1 := resolveApplianceCreds("10.0.0.1", "BIG-IP", "", "", "", "", false)
	if creds1.Password != "secret1" {
		t.Errorf("expected secret1 for 10.0.0.1, got %q", creds1.Password)
	}

	// 2. Target exactly matches BIGIQ_HOST
	creds2 := resolveApplianceCreds("10.0.0.2", "BIG-IQ", "", "", "", "", false)
	if creds2.Password != "secret2" {
		t.Errorf("expected secret2 for 10.0.0.2, got %q", creds2.Password)
	}

	// 3. Unrelated host should NOT get leaked passwords
	creds3 := resolveApplianceCreds("1.2.3.4", "BIG-IP", "", "", "", "", false)
	if creds3.Password != "" {
		t.Errorf("expected NO password for unrelated host 1.2.3.4, got leaked password %q", creds3.Password)
	}
}

func TestDetectApplianceKind_DoesNotZeroCallerPasswordBytes(t *testing.T) {
	pw := "ValidLabPass123456"
	pwBytes := []byte(pw)

	// Unreachable loopback port: detectApplianceKind creates a temporary client and defers c.Zero().
	// It must copy pwBytes rather than zeroing the caller's slice before push/pull runs.
	gotKind := detectApplianceKind(context.Background(), "http://127.0.0.1:1", 1, "admin", pw, pwBytes, "", "", "BIG-IP")
	if gotKind != "BIG-IP" {
		t.Errorf("expected fallback kind BIG-IP, got %q", gotKind)
	}
	if string(pwBytes) != pw {
		t.Fatalf("detectApplianceKind corrupted caller pwBytes: got %q (len=%d), want %q", string(pwBytes), len(pwBytes), pw)
	}
}

func TestRunMain_DisarmsWatchdogOnNormalReturn(t *testing.T) {
	origTimeout := shutdownWatchdogTimeout
	origForceExit := forceExitFunc
	defer func() {
		shutdownWatchdogTimeout = origTimeout
		forceExitFunc = origForceExit
	}()

	exitCh := make(chan int, 1)
	shutdownWatchdogTimeout = 20 * time.Millisecond
	forceExitFunc = func(code int) {
		select {
		case exitCh <- code:
		default:
		}
	}

	runMain([]string{"myf5", "version"})

	timer := time.NewTimer(60 * time.Millisecond)
	defer timer.Stop()
	select {
	case code := <-exitCh:
		t.Fatalf("expected shutdown watchdog to be disarmed on normal return, but forceExitFunc(%d) was called", code)
	case <-timer.C:
	}
}

func TestRunMain_WatchdogForcesExitOnHungShutdown(t *testing.T) {
	origTimeout := shutdownWatchdogTimeout
	origForceExit := forceExitFunc
	origSignalNotify := signalNotifyContext
	origExecSubcmd := executeSubcommandFunc
	defer func() {
		shutdownWatchdogTimeout = origTimeout
		forceExitFunc = origForceExit
		signalNotifyContext = origSignalNotify
		executeSubcommandFunc = origExecSubcmd
	}()

	exitCh := make(chan int, 1)
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	runDoneCh := make(chan struct{})
	cancelCh := make(chan context.CancelFunc, 1)

	shutdownWatchdogTimeout = 20 * time.Millisecond
	forceExitFunc = func(code int) {
		select {
		case exitCh <- code:
		default:
		}
	}
	signalNotifyContext = func(parent context.Context) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(parent)
		cancelCh <- cancel
		return ctx, cancel
	}
	executeSubcommandFunc = func(ctx context.Context, subcommand string, args []string) {
		close(startedCh)
		<-releaseCh
	}

	go func() {
		defer close(runDoneCh)
		runMain([]string{"myf5", "version"})
	}()

	<-startedCh
	cancel := <-cancelCh
	cancel()

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case code := <-exitCh:
		if code != 130 {
			t.Fatalf("expected forceExitFunc(130), got %d", code)
		}
	case <-timer.C:
		close(releaseCh)
		<-runDoneCh
		t.Fatal("timed out waiting for shutdown watchdog to invoke forceExitFunc(130)")
	}

	close(releaseCh)
	<-runDoneCh
}

func TestRunMain_DisarmsWatchdogWhenShutdownCompletesBeforeTimeout(t *testing.T) {
	origTimeout := shutdownWatchdogTimeout
	origForceExit := forceExitFunc
	origSignalNotify := signalNotifyContext
	origExecSubcmd := executeSubcommandFunc
	defer func() {
		shutdownWatchdogTimeout = origTimeout
		forceExitFunc = origForceExit
		signalNotifyContext = origSignalNotify
		executeSubcommandFunc = origExecSubcmd
	}()

	exitCh := make(chan int, 1)
	startedCh := make(chan struct{})
	runDoneCh := make(chan struct{})
	cancelCh := make(chan context.CancelFunc, 1)

	shutdownWatchdogTimeout = 80 * time.Millisecond
	forceExitFunc = func(code int) {
		select {
		case exitCh <- code:
		default:
		}
	}
	signalNotifyContext = func(parent context.Context) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(parent)
		cancelCh <- cancel
		return ctx, cancel
	}
	executeSubcommandFunc = func(ctx context.Context, subcommand string, args []string) {
		close(startedCh)
		<-ctx.Done()
		time.Sleep(15 * time.Millisecond)
	}

	go func() {
		defer close(runDoneCh)
		runMain([]string{"myf5", "version"})
	}()

	<-startedCh
	cancel := <-cancelCh
	cancel()
	<-runDoneCh

	timer := time.NewTimer(120 * time.Millisecond)
	defer timer.Stop()
	select {
	case code := <-exitCh:
		t.Fatalf("expected watchdog to disarm when shutdown finishes before timeout, but forceExitFunc(%d) was called", code)
	case <-timer.C:
	}
}

func TestResolveApplianceCreds_TLSFlagsAndEnvVars(t *testing.T) {
	isolateTestCredentials(t)

	tmpDir := t.TempDir()
	caBigIP := filepath.Join(tmpDir, "bigip-ca.pem")
	caBigIQ := filepath.Join(tmpDir, "bigiq-ca.pem")
	caFlag := filepath.Join(tmpDir, "flag-ca.pem")
	for _, p := range []string{caBigIP, caBigIQ, caFlag} {
		if err := os.WriteFile(p, []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	pinBigIP := strings.Repeat("a", 64)
	pinBigIQ := strings.Repeat("b", 64)
	pinFlag := "sha256:" + strings.Repeat("CC:", 31) + "CC"
	wantPinFlag := strings.Repeat("c", 64)

	t.Setenv("BIGIP_HOST", "10.0.0.1")
	t.Setenv("BIGIP_CA_CERT", caBigIP)
	t.Setenv("BIGIP_TLS_PIN", pinBigIP)
	t.Setenv("BIGIQ_HOST", "10.0.0.2")
	t.Setenv("BIGIQ_CA_CERT", caBigIQ)
	t.Setenv("BIGIQ_TLS_PIN", pinBigIQ)

	// 1. BIG-IP host picks up BIGIP_CA_CERT / BIGIP_TLS_PIN
	ipCreds := resolveApplianceCreds("10.0.0.1", "BIG-IP", "", "", "", "", false)
	if ipCreds.CACert != caBigIP || ipCreds.TLSPin != pinBigIP {
		t.Errorf("expected BIGIP TLS env vars, got CACert=%q TLSPin=%q", ipCreds.CACert, ipCreds.TLSPin)
	}

	// 2. BIG-IQ host picks up BIGIQ_CA_CERT / BIGIQ_TLS_PIN
	iqCreds := resolveApplianceCreds("10.0.0.2", "BIG-IQ", "", "", "", "", false)
	if iqCreds.CACert != caBigIQ || iqCreds.TLSPin != pinBigIQ {
		t.Errorf("expected BIGIQ TLS env vars, got CACert=%q TLSPin=%q", iqCreds.CACert, iqCreds.TLSPin)
	}

	// 3. Unrelated host does not inherit BIGIP_HOST / BIGIQ_HOST bound TLS vars
	otherCreds := resolveApplianceCreds("10.0.0.99", "BIG-IP", "", "", "", "", false)
	if otherCreds.CACert != "" || otherCreds.TLSPin != "" {
		t.Errorf("expected empty TLS vars for unrelated host, got CACert=%q TLSPin=%q", otherCreds.CACert, otherCreds.TLSPin)
	}

	// 4. Explicit CLI flags override env vars and canonicalize pin
	flagCreds := resolveApplianceCredsWithTLS("10.0.0.1", "BIG-IP", "", "", "", "", "", caFlag, pinFlag, false)
	if flagCreds.CACert != caFlag || flagCreds.TLSPin != wantPinFlag {
		t.Errorf("expected flag override CACert=%q TLSPin=%q, got CACert=%q TLSPin=%q", caFlag, wantPinFlag, flagCreds.CACert, flagCreds.TLSPin)
	}

	// 5. BIG-IQ target preference without host binding prefers BIGIQ_* over BIGIP_*
	t.Setenv("BIGIP_HOST", "")
	t.Setenv("BIGIQ_HOST", "")
	iqPref := resolveApplianceCreds("10.0.0.50", "bigiq", "", "", "", "", false)
	if iqPref.CACert != caBigIQ || iqPref.TLSPin != pinBigIQ {
		t.Errorf("expected BIGIQ_* precedence for bigiq target, got CACert=%q TLSPin=%q", iqPref.CACert, iqPref.TLSPin)
	}
}

func TestCLI_TLSFlagValidationAndSubcommands(t *testing.T) {
	isolateTestCredentials(t)

	tmpDir := t.TempDir()
	localFile := filepath.Join(tmpDir, "upload.txt")
	if err := os.WriteFile(localFile, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	missingCA := filepath.Join(tmpDir, "missing-ca.pem")

	// Early validation errors (must exit 1 before any network activity)
	invalidCmds := [][]string{
		{"bigip", "ready", "10.1.1.4", "--tls-pin", "bad-pin"},
		{"bigiq", "ready", "10.1.1.4", "--tls-pin="},
		{"ready", "10.1.1.4", "--ca-cert", missingCA},
		{"info", "10.1.1.4", "--ca-cert="},
		{"serial", "10.1.1.4", "--tls-pin", "1234"},
		{"qkview", "10.1.1.4", "--tls-pin=" + "zzzz"},
		{"geoip", "10.1.1.4", "/var/tmp/geoip.zip", "--ca-cert", missingCA},
		{"push", "10.1.1.4", localFile, "--tls-pin", "not-hex"},
		{"push", "10.1.1.4", localFile, "--ca-cert=" + missingCA},
		{"pull", "10.1.1.4", "/shared/images/a.iso", "--tls-pin="},
		{"pull", "10.1.1.4", "/shared/images/a.iso", "--ca-cert", missingCA},
		{"downloads", "get", "BIG-IP", "big-ip_v17.x", "17.5.1", "Base", "a.iso", "--push", "10.1.1.4", "--push-tls-pin", "bad"},
		{"downloads", "get", "BIG-IP", "big-ip_v17.x", "17.5.1", "Base", "a.iso", "--push", "10.1.1.4", "--push-tls-pin="},
		{"downloads", "get", "BIG-IP", "big-ip_v17.x", "17.5.1", "Base", "a.iso", "--push", "10.1.1.4", "--push-ca-cert", missingCA},
		{"downloads", "get", "BIG-IP", "big-ip_v17.x", "17.5.1", "Base", "a.iso", "--push", "10.1.1.4", "--push-ca-cert="},
	}

	for _, argv := range invalidCmds {
		code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), argv[0], argv[1:])
		})
		if !exited || code != 1 {
			t.Errorf("command %v expected exit 1, got code=%d exited=%v", argv, code, exited)
		}
	}

	// Offline net.Pipe TLS tests across appliance CLI subcommands
	bigipMux := http.NewServeMux()
	bigipMux.HandleFunc("/mgmt/tm/sys/ready", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"kind":"tm:sys:ready"}`))
	})
	bigipMux.HandleFunc("/mgmt/tm/sys/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"entries":{"https://localhost/mgmt/tm/sys/version/0":{"nestedStats":{"entries":{"Product":{"description":"BIG-IP"},"Version":{"description":"17.5.1"},"Build":{"description":"0.0.1"}}}}}}`))
	})
	bigipMux.HandleFunc("/mgmt/shared/identified-devices/config/device-info", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"chassisSerialNumber":"f5-cli-test-sn","registrationKey":"REG-12345","product":"BIG-IP","version":"17.5.1"}`))
	})
	bigipMux.HandleFunc("/mgmt/tm/sys/hardware", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"entries":{"https://localhost/mgmt/tm/sys/hardware/system-info":{"nestedStats":{"entries":{"chassisSerialNum":{"description":"f5-cli-test-sn"}}}}}}`))
	})
	bigipMux.HandleFunc("/mgmt/shared/file-transfer/uploads/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"localFilePath":"/var/config/rest/downloads/upload.txt"}`))
	})
	bigipMux.HandleFunc("/mgmt/tm/util/bash", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"command":"run"}`))
	})
	bigipMux.HandleFunc("/mgmt/cm/autodeploy/software-image-downloads/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-3/4")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("iso!"))
	})

	t.Setenv("BIGIP_USER", "admin")
	t.Setenv("BIGIP_PASSWORD", "ValidPass123")

	t.Run("self-signed appliance CLI flags (--tls-pin, --strict-tls)", func(t *testing.T) {
		env := startPipeApplianceTLS(t, bigipMux, true, "cli-self.lab", nil)

		// ready with valid --tls-pin passes
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "ready", []string{env.Host, "--tls-pin", "sha256:" + env.LeafPinHex})
		}); exited {
			t.Fatalf("ready with valid --tls-pin exited with %d", code)
		}

		// ready with wrong --tls-pin= fails
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "bigip", []string{"ready", env.Host, "--tls-pin=" + env.WrongPinHex})
		}); !exited || code != 1 {
			t.Fatalf("ready with wrong --tls-pin expected exit 1, got code=%d exited=%v", code, exited)
		}

		// ready with --strict-tls against self-signed fails
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "bigip", []string{"ready", env.Host, "--strict-tls"})
		}); !exited || code != 1 {
			t.Fatalf("ready with --strict-tls expected exit 1, got code=%d exited=%v", code, exited)
		}

		// serial with --tls-pin= passes
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "serial", []string{env.Host, "--tls-pin=" + env.LeafPinHex})
		}); exited {
			t.Fatalf("serial with --tls-pin= exited with %d", code)
		}

		// push with --tls-pin passes; with --strict-tls fails
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "push", []string{env.Host, localFile, "--method", "icontrol", "--tls-pin", env.LeafPinHex})
		}); exited {
			t.Fatalf("push with --tls-pin exited with %d", code)
		}
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "push", []string{env.Host, localFile, "--method", "icontrol", "--strict-tls"})
		}); !exited || code != 1 {
			t.Fatalf("push with --strict-tls expected exit 1, got code=%d exited=%v", code, exited)
		}
	})

	t.Run("CA-signed appliance CLI flags (--ca-cert, --strict-tls)", func(t *testing.T) {
		env := startPipeApplianceTLS(t, bigipMux, false, "cli-ca.lab", nil)

		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "appliance", []string{"info", env.Host, "--ca-cert", env.CACertPath, "--strict-tls", "--json"})
		}); exited {
			t.Fatalf("appliance info with --ca-cert --strict-tls exited with %d", code)
		}

		pullDest := filepath.Join(tmpDir, "pulled.iso")
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "pull", []string{env.Host, "/shared/images/test.iso", "-o", pullDest, "--method", "icontrol", "--ca-cert=" + env.CACertPath, "--strict-tls"})
		}); exited {
			t.Fatalf("pull with --ca-cert= --strict-tls exited with %d", code)
		}
		got, err := os.ReadFile(pullDest)
		if err != nil || string(got) != "iso!" {
			t.Fatalf("pull wrote %q (err=%v), want %q", string(got), err, "iso!")
		}
	})

	t.Run("downloads get --push with --push-tls-pin and --push-strict-tls", func(t *testing.T) {
		isoPayload := []byte("mock-bigip-iso-bytes")
		sum := sha256.Sum256(isoPayload)
		sumHex := hex.EncodeToString(sum[:])

		dlMux := http.NewServeMux()
		dlMux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-dl-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		})
		dlMux.HandleFunc(downloads.DownloadsPrefix+"/product/BIG-IP/big-ip_v17.x/17.5.1/english/Base/test.iso", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"downloadLinks":[{"href":"https://` + downloads.DefaultDownloadsFQDN + `/cdn/test.iso","region":"US"}],"hashes":[{"algorithm":"sha256","value":"` + sumHex + `"}]}}`))
		})
		dlMux.HandleFunc("/cdn/test.iso", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(isoPayload)
		})

		dlDialer := newInMemoryPipeTLSDialer(t, dlMux, downloads.DefaultDownloadsFQDN)
		appEnv := startPipeApplianceTLS(t, bigipMux, true, "cli-dl-push.lab", dlDialer)

		t.Setenv("F5_CLIENT_ID", "test-client")
		t.Setenv("F5_CLIENT_SECRET", "test-secret")
		t.Setenv("F5_AUTH_FQDN", "http://auth.test")

		dlOut := filepath.Join(tmpDir, "dl-test.iso")
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "downloads", []string{
				"get", "BIG-IP", "big-ip_v17.x", "17.5.1", "Base", "test.iso",
				"-o", dlOut,
				"--push", appEnv.Host,
				"--push-method", "icontrol",
				"--push-tls-pin", appEnv.LeafPinHex,
			})
		}); exited {
			t.Fatalf("downloads get --push --push-tls-pin exited with %d", code)
		}

		// --push-strict-tls without CA or pin must fail against self-signed appliance
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "downloads", []string{
				"get", "BIG-IP", "big-ip_v17.x", "17.5.1", "Base", "test.iso",
				"-o", dlOut,
				"--push", appEnv.Host,
				"--push-method", "icontrol",
				"--push-strict-tls",
			})
		}); !exited || code != 1 {
			t.Fatalf("downloads get --push --push-strict-tls expected exit 1, got code=%d exited=%v", code, exited)
		}

		// --push-ca-cert with CA-signed appliance succeeds
		caAppEnv := startPipeApplianceTLS(t, bigipMux, false, "cli-dl-ca.lab", dlDialer)
		if code, exited := runWithExitCapture(func() {
			executeSubcommand(context.Background(), "downloads", []string{
				"get", "BIG-IP", "big-ip_v17.x", "17.5.1", "Base", "test.iso",
				"-o", dlOut,
				"--push", caAppEnv.Host,
				"--push-method", "icontrol",
				"--push-ca-cert=" + caAppEnv.CACertPath,
				"--push-strict-tls",
			})
		}); exited {
			t.Fatalf("downloads get --push --push-ca-cert exited with %d", code)
		}
		_ = client.GetGlobalProxy()
	})
}
