package bigip

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myf5-cli/pkg/client"
)

func TestCheckReady(t *testing.T) {
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mgmt/tm/sys/ready" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"kind": "tm:sys:ready"}`))
			return
		}
		if r.URL.Path == "/mgmt/tm/sys/version" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		t.Errorf("unexpected path: %s", r.URL.Path)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	ready, err := c.CheckReady(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ready {
		t.Errorf("expected appliance to be ready")
	}

	kind, err := c.CheckReadyWithKind(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if kind != "BIG-IP" {
		t.Errorf("expected BIG-IP, got %q", kind)
	}
}

// TestCheckReadyWithKind_NotReady pins the contract the `ready` command relies
// on to set its exit code: a device that answers but is not ready yields an
// empty kind and a nil error. The caller must treat the empty kind, not the nil
// error, as the failure signal. The lab matrix caught `bigiq ready` printing
// NOT READY while still exiting 0 because that distinction was missed.
func TestCheckReadyWithKind_NotReady(t *testing.T) {
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Neither the BIG-IP readiness route nor the BIG-IQ echo fallback
		// reports availability, so no appliance kind can be established.
		switch r.URL.Path {
		case "/mgmt/tm/sys/ready", "/mgmt/shared/echo":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	kind, err := c.CheckReadyWithKind(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if kind != "" {
		t.Errorf("expected empty kind for an unready appliance, got %q", kind)
	}

	ready, err := c.CheckReady(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ready {
		t.Error("expected CheckReady to report not ready")
	}
}

func TestCheckReadyWithKind_BIGIQ(t *testing.T) {
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mgmt/tm/sys/ready" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Path == "/mgmt/shared/echo" {
			w.WriteHeader(http.StatusOK)
			return
		}
		t.Errorf("unexpected path: %s", r.URL.Path)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	kind, err := c.CheckReadyWithKind(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if kind != "BIG-IQ" {
		t.Errorf("expected BIG-IQ, got %q", kind)
	}
}

func TestBaseURLAndURLNormalization(t *testing.T) {
	tests := []struct {
		inputHost string
		inputPort int
		wantBase  string
	}{
		{"10.1.1.4", 443, "https://10.1.1.4"},
		{"https://00000000-0000-0000-0000-000000000000.access.udf.f5.com/", 443, "https://00000000-0000-0000-0000-000000000000.access.udf.f5.com"},
		{"00000000-0000-0000-0000-000000000000.access.udf.f5.com", 443, "https://00000000-0000-0000-0000-000000000000.access.udf.f5.com"},
		{"http://127.0.0.1:8080", 8080, "http://127.0.0.1:8080"},
		{"10.1.1.4:8443", 0, "https://10.1.1.4:8443"},
		{"https://bigip.lab.local:8443/", 0, "https://bigip.lab.local:8443"},
	}

	for _, tc := range tests {
		c := NewClient(tc.inputHost, tc.inputPort, "admin", "secret")
		if got := c.BaseURL(); got != tc.wantBase {
			t.Errorf("NewClient(%q, %d).BaseURL() = %q, want %q", tc.inputHost, tc.inputPort, got, tc.wantBase)
		}
	}
}

func TestValidateQKViewFilename(t *testing.T) {
	valid := []string{
		"myqkview.qkview",
		"qkview_10.1.1.4_1600000000.qkview",
		"backup-2026-09-30.qkview",
		"my_appliance_qkview",
	}
	for _, f := range valid {
		if err := ValidateQKViewFilename(f); err != nil {
			t.Errorf("expected valid filename %q, got error: %v", f, err)
		}
	}

	invalid := []string{
		"qkview; rm -rf /; .qkview",
		"qkview$(reboot).qkview",
		"qkview`id`.qkview",
		"../../etc/passwd",
		"qkview|cat /etc/shadow",
		"qkview&touch /tmp/pwned",
		"",
	}
	for _, f := range invalid {
		if err := ValidateQKViewFilename(f); err == nil {
			t.Errorf("expected rejection for malicious/invalid filename %q, got nil error", f)
		}
	}
}

func TestDownloadFromURI(t *testing.T) {
	testData := []byte("f5-mock-download-content-54321")
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Range", fmt.Sprintf("0-%d/%d", len(testData)-1, len(testData)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(testData)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	tempDir := t.TempDir()
	destFile := filepath.Join(tempDir, "downloaded.iso")

	var progressCalled bool
	err := c.DownloadFromURI(context.Background(), "/mgmt/cm/autodeploy/software-image-downloads/BIGIP-17.1.1.iso", destFile, func(transferred, total int64) {
		progressCalled = true
	})
	if err != nil {
		t.Fatalf("DownloadFromURI failed: %v", err)
	}

	content, err := os.ReadFile(destFile)
	if err != nil {
		t.Fatalf("failed to read destFile: %v", err)
	}
	if string(content) != string(testData) {
		t.Errorf("expected content %q, got %q", string(testData), string(content))
	}
	if !progressCalled {
		t.Errorf("expected progress callback to be called")
	}

	info, err := os.Stat(destFile)
	if err != nil {
		t.Fatalf("failed to stat destFile: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm() != 0600 {
			t.Errorf("expected file mode 0600, got %04o", info.Mode().Perm())
		}
	}
}

func TestDeleteQKView(t *testing.T) {
	var receivedMethod, receivedPath, receivedAuth string
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedMethod = r.Method
		receivedPath = r.URL.Path
		receivedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	err := c.DeleteQKView(context.Background(), "test.qkview")
	if err != nil {
		t.Fatalf("DeleteQKView failed: %v", err)
	}

	if receivedMethod != http.MethodDelete {
		t.Errorf("expected DELETE method, got %s", receivedMethod)
	}
	if receivedPath != "/mgmt/cm/autodeploy/qkview/test.qkview" {
		t.Errorf("unexpected path: %s", receivedPath)
	}
	if receivedAuth == "" {
		t.Errorf("expected basic auth header")
	}

	// Test invalid filename rejection
	if err := c.DeleteQKView(context.Background(), "../invalid"); err == nil {
		t.Errorf("expected error for path traversal filename")
	}
}

func TestGenerateQKViewDefaultFilenameISO8601(t *testing.T) {
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"command":"run","utilCmdArgs":"-f /var/tmp/qkviews/test.qkview","status":"completed"}`))
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	filename, err := c.GenerateQKViewWithStatus(context.Background(), "", true, nil)
	if err != nil {
		t.Fatalf("GenerateQKViewWithStatus failed: %v", err)
	}

	re := regexp.MustCompile(`^qkview_.*_\d{8}T\d{6}Z\.qkview$`)
	if !re.MatchString(filename) {
		t.Errorf("expected filename matching ISO-8601 UTC timestamp pattern, got %q", filename)
	}
}

func TestGenerateQKViewBIGIQFallback(t *testing.T) {
	bashCalled := false
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/mgmt/tm/util/qkview" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Path == "/mgmt/tm/util/bash" {
			bashCalled = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"commandResult":"success"}`))
			return
		}
		if r.URL.Path == "/mgmt/cm/autodeploy/qkview" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	filename, err := c.GenerateQKViewWithStatus(context.Background(), "test.qkview", true, nil)
	if err != nil {
		t.Fatalf("GenerateQKViewWithStatus failed: %v", err)
	}

	if filename != "test.qkview" {
		t.Errorf("expected test.qkview, got %q", filename)
	}
	if !bashCalled {
		t.Errorf("expected bash fallback to be called for BIG-IQ")
	}
}

func TestValidateHost(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		wantHost string
		wantIPv6 bool
		wantErr  bool
	}{
		{"IPv4 standard", "10.1.1.4", "10.1.1.4", false, false},
		{"IPv4 loopback", "127.0.0.1", "127.0.0.1", false, false},
		{"IPv6 unbracketed", "2001:db8::1", "2001:db8::1", true, false},
		{"IPv6 bracketed", "[2001:db8::1]", "2001:db8::1", true, false},
		{"IPv6 loopback unbracketed", "::1", "::1", true, false},
		{"IPv6 loopback bracketed", "[::1]", "::1", true, false},
		{"RFC 1123 hostname", "bigip.lab.local", "bigip.lab.local", false, false},
		{"RFC 1123 single label", "localhost", "localhost", false, false},
		{"RFC 1123 with hyphen", "f5-appliance-01.prod.example.com", "f5-appliance-01.prod.example.com", false, false},

		// Rejections
		{"Empty string", "", "", false, true},
		{"Whitespace", "   ", "", false, true},
		{"Shell injection semicolon", "10.1.1.4; rm -rf /", "", false, true},
		{"Shell injection pipe", "10.1.1.4 | cat /etc/passwd", "", false, true},
		{"Shell injection backtick", "10.1.1.4`id`", "", false, true},
		{"Shell injection subshell", "10.1.1.4$(reboot)", "", false, true},
		{"Prohibited slash", "10.1.1.4/path", "", false, true},
		{"Bracketed IPv4", "[10.1.1.4]", "", false, true},
		{"Invalid IPv4 out of range", "999.999.999.999", "", false, true},
		{"Invalid IPv4 extra octet", "1.2.3.4.5", "", false, true},
		{"Invalid IPv4 partial", "10.1.1", "", false, true},
		{"Invalid IPv6 hex", "[2001:xyz::1]", "", false, true},
		{"Invalid IPv6 double double-colon", "2001::db8::1", "", false, true},
		{"Hostname with special char", "bad@hostname.domain.com", "", false, true},
		{"Hostname with leading hyphen", "-bad-hostname.domain.com", "", false, true},
		{"Hostname with trailing hyphen", "bad-hostname-.domain.com", "", false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotHost, gotIPv6, err := ValidateHost(tt.host)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateHost(%q) err = %v, wantErr = %v", tt.host, err, tt.wantErr)
			}
			if !tt.wantErr {
				if gotHost != tt.wantHost {
					t.Errorf("ValidateHost(%q) gotHost = %q, want %q", tt.host, gotHost, tt.wantHost)
				}
				if gotIPv6 != tt.wantIPv6 {
					t.Errorf("ValidateHost(%q) gotIPv6 = %v, want %v", tt.host, gotIPv6, tt.wantIPv6)
				}
			}
		})
	}
}

func TestParseAndValidateApplianceHost(t *testing.T) {
	tests := []struct {
		name        string
		rawHost     string
		defaultPort int
		wantScheme  string
		wantHost    string
		wantPort    int
		wantIPv6    bool
		wantErr     bool
	}{
		{"Plain IPv4", "10.1.1.4", 443, "https", "10.1.1.4", 443, false, false},
		{"HTTP non-loopback forbidden", "http://appliance.lab.local", 0, "", "", 0, false, true},
		{"HTTP loopback IPv4 allowed for mock tests", "http://127.0.0.1:8080", 0, "http", "127.0.0.1", 8080, false, false},
		{"HTTP loopback localhost allowed for mock tests", "http://localhost:8080", 0, "http", "localhost", 8080, false, false},
		{"SSH URL custom port", "ssh://[2001:db8::1]:2222/", 22, "ssh", "2001:db8::1", 2222, true, false},
		{"IPv6 bracketed with port", "[::1]:9443", 443, "https", "::1", 9443, true, false},
		{"IPv6 unbracketed without port", "2001:db8::1", 443, "https", "2001:db8::1", 443, true, false},
		{"Invalid host injection", "10.1.1.4; rm -rf /", 443, "", "", 0, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme, host, port, isIPv6, err := ParseAndValidateApplianceHost(tt.rawHost, tt.defaultPort)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseAndValidateApplianceHost(%q) err = %v, wantErr = %v", tt.rawHost, err, tt.wantErr)
			}
			if !tt.wantErr {
				if scheme != tt.wantScheme {
					t.Errorf("scheme = %q, want %q", scheme, tt.wantScheme)
				}
				if host != tt.wantHost {
					t.Errorf("host = %q, want %q", host, tt.wantHost)
				}
				if port != tt.wantPort {
					t.Errorf("port = %d, want %d", port, tt.wantPort)
				}
				if isIPv6 != tt.wantIPv6 {
					t.Errorf("isIPv6 = %v, want %v", isIPv6, tt.wantIPv6)
				}
			}
		})
	}
}

func TestNewClientWithOptions(t *testing.T) {
	// Valid options with IPv6 bracketed host
	opts := ClientOptions{
		Host:     "[2001:db8::1]:8443",
		Port:     443,
		Username: "admin",
		Password: "secretpassword",
	}
	c, err := NewClientWithOptions(opts)
	if err != nil {
		t.Fatalf("unexpected error creating client: %v", err)
	}
	if c.Host != "2001:db8::1" {
		t.Errorf("client host = %q, want %q", c.Host, "2001:db8::1")
	}
	if c.Port != 8443 {
		t.Errorf("client port = %d, want %d", c.Port, 8443)
	}
	if wantBase := "https://[2001:db8::1]:8443"; c.BaseURL() != wantBase {
		t.Errorf("client BaseURL() = %q, want %q", c.BaseURL(), wantBase)
	}

	// Invalid host rejection
	badOpts := ClientOptions{
		Host: "invalid;host",
	}
	_, err = NewClientWithOptions(badOpts)
	if err == nil {
		t.Errorf("expected error for invalid host")
	}
}

func TestCreateQKViewTaskWithOptions(t *testing.T) {
	var receivedBody string
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mgmt/cm/autodeploy/qkview" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method: %s", r.Method)
		}
		b, _ := os.ReadFile("/dev/null")
		_ = b
		buf := make([]byte, 1024)
		n, _ := r.Body.Read(buf)
		receivedBody = string(buf[:n])

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"id":"task-12345","status":"IN_PROGRESS","name":"qkview_test.qkview"}`))
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	task, err := c.CreateQKViewTaskWithOptions(context.Background(), "qkview_test.qkview", []string{"-s0"})
	if err != nil {
		t.Fatalf("CreateQKViewTaskWithOptions failed: %v", err)
	}
	if task.ID != "task-12345" {
		t.Errorf("task ID = %q, want task-12345", task.ID)
	}
	if !strings.Contains(receivedBody, `"-s0"`) {
		t.Errorf("expected request body to contain -s0 option, got %s", receivedBody)
	}
}

func TestGetEndpointExample(t *testing.T) {
	mockJSON := `{"name":"pool_1","members":[{"name":"node1:80"}]}`
	var requestedPath string
	var authHeader string

	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		authHeader = r.Header.Get("Authorization")
		if r.URL.Path == "/mgmt/tm/ltm/pool/example" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(mockJSON))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())

	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	// 1. Test normalization with "tm/ltm/pool"
	out, err := c.GetEndpointExample(context.Background(), "tm/ltm/pool")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if requestedPath != "/mgmt/tm/ltm/pool/example" {
		t.Errorf("requestedPath = %q, want /mgmt/tm/ltm/pool/example", requestedPath)
	}
	if !strings.HasPrefix(authHeader, "Basic ") {
		t.Errorf("missing or invalid auth header: %q", authHeader)
	}
	if !strings.Contains(string(out), "  \"name\": \"pool_1\"") {
		t.Errorf("expected pretty-printed JSON, got:\n%s", string(out))
	}

	// 2. Test already with /mgmt/ and /example
	_, err = c.GetEndpointExample(context.Background(), "/mgmt/tm/ltm/pool/example/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if requestedPath != "/mgmt/tm/ltm/pool/example" {
		t.Errorf("requestedPath = %q, want /mgmt/tm/ltm/pool/example", requestedPath)
	}

	// 3. Test 404
	_, err = c.GetEndpointExample(context.Background(), "tm/nonexistent")
	if err == nil {
		t.Errorf("expected 404 error, got nil")
	}

	// 4. Test empty endpoint
	_, err = c.GetEndpointExample(context.Background(), "   ")
	if err == nil {
		t.Errorf("expected error on empty endpoint, got nil")
	}
}

func TestClientZero(t *testing.T) {
	t.Run("scrubs PasswordBytes and clears Password", func(t *testing.T) {
		pw := []byte("super-secret-password-xyz")
		client, err := NewClientWithOptions(ClientOptions{
			Host:          "192.0.2.1",
			Port:          443,
			Username:      "admin",
			Password:      string(pw),
			PasswordBytes: pw,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		client.Zero()

		if client.Password != "" {
			t.Errorf("Password was not cleared: %q", client.Password)
		}
		if client.PasswordBytes != nil {
			t.Errorf("PasswordBytes was not cleared to nil")
		}
		for i, v := range pw {
			if v != 0 {
				t.Errorf("byte %d was not zeroed: %d", i, v)
			}
		}
	})

	t.Run("handles nil safely", func(t *testing.T) {
		var nilClient *Client
		nilClient.Zero() // Must not panic
	})
}

func TestSCPOptionsZero(t *testing.T) {
	pw := []byte("ssh-pass-123")
	passphrase := []byte("passphrase-456")

	opts := &SCPOptions{
		Host:            "192.0.2.1",
		Port:            22,
		Username:        "admin",
		Password:        string(pw),
		PasswordBytes:   pw,
		Passphrase:      string(passphrase),
		PassphraseBytes: passphrase,
	}

	opts.Zero()

	if opts.Password != "" {
		t.Errorf("Password not cleared: %q", opts.Password)
	}
	if opts.Passphrase != "" {
		t.Errorf("Passphrase not cleared: %q", opts.Passphrase)
	}
	if opts.PasswordBytes != nil {
		t.Errorf("PasswordBytes not nil")
	}
	if opts.PassphraseBytes != nil {
		t.Errorf("PassphraseBytes not nil")
	}

	for i, v := range pw {
		if v != 0 {
			t.Errorf("pw byte %d not zeroed: %d", i, v)
		}
	}
	for i, v := range passphrase {
		if v != 0 {
			t.Errorf("passphrase byte %d not zeroed: %d", i, v)
		}
	}

	var nilOpts *SCPOptions
	nilOpts.Zero() // Must not panic
}

func TestTransferOptionsZero(t *testing.T) {
	pw := []byte("secret_pw_transfer")
	passphrase := []byte("secret_pass_transfer")

	opts := &TransferOptions{
		TargetType:         "bigip",
		Method:             MethodAuto,
		Username:           "admin",
		Password:           string(pw),
		PasswordBytes:      pw,
		SSHPassphrase:      string(passphrase),
		SSHPassphraseBytes: passphrase,
	}

	opts.Zero()

	if opts.Password != "" {
		t.Errorf("Password not cleared: %q", opts.Password)
	}
	if opts.SSHPassphrase != "" {
		t.Errorf("SSHPassphrase not cleared: %q", opts.SSHPassphrase)
	}
	if opts.PasswordBytes != nil {
		t.Errorf("PasswordBytes not nil")
	}
	if opts.SSHPassphraseBytes != nil {
		t.Errorf("SSHPassphraseBytes not nil")
	}

	for i, v := range pw {
		if v != 0 {
			t.Errorf("pw byte %d not zeroed: %d", i, v)
		}
	}
	for i, v := range passphrase {
		if v != 0 {
			t.Errorf("passphrase byte %d not zeroed: %d", i, v)
		}
	}

	var nilOpts *TransferOptions
	nilOpts.Zero() // Must not panic
}

func TestValidateApplianceUsername(t *testing.T) {
	tests := []struct {
		name     string
		username string
		wantErr  bool
	}{
		{"valid", "admin", false},
		{"valid email", "user@domain.com", false},
		{"colon injection", "admin:pass", true},
		{"spaces", "admin user", true},
		{"shell meta", "admin;ls", true},
		{"ANSI escapes", "admin\033[0m", true},
		{"empty", "", true},
		{"too long", "a" + string(make([]byte, 64)), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateApplianceUsername(tt.username)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateApplianceUsername() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidatePort(t *testing.T) {
	tests := []struct {
		port    string
		wantErr bool
	}{
		{"22", false},
		{"443", false},
		{"8443", false},
		{"0", true},
		{"-1", true},
		{"65536", true},
		{"abc", true},
	}

	for _, tt := range tests {
		t.Run(tt.port, func(t *testing.T) {
			_, err := ValidatePort(tt.port)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePort() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateCredentialFilePath(t *testing.T) {
	tmpDir := t.TempDir()

	validFile := filepath.Join(tmpDir, "valid.key")
	os.WriteFile(validFile, []byte("key content"), 0600)

	emptyFile := filepath.Join(tmpDir, "empty.key")
	os.WriteFile(emptyFile, []byte(""), 0600)

	largeFile := filepath.Join(tmpDir, "large.key")
	largeData := make([]byte, 1024*1024+1)
	os.WriteFile(largeFile, largeData, 0600)

	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"valid", validFile, false},
		{"nonexistent", filepath.Join(tmpDir, "missing.key"), true},
		{"directory", tmpDir, true},
		{"empty file", emptyFile, true},
		{"large file", largeFile, true},
		{"null byte", filepath.Join(tmpDir, "file\x00.key"), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ValidateCredentialFilePath(tt.path, "test")
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateCredentialFilePath() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseAndValidateApplianceHost_EmbeddedCreds(t *testing.T) {
	_, _, _, _, err := ParseAndValidateApplianceHost("https://admin:secret@10.1.1.4", 443)
	if err == nil {
		t.Errorf("ParseAndValidateApplianceHost() expected error for embedded credentials")
	}
}

func TestValidateAppliancePassword_K2873(t *testing.T) {
	// 32 K2873 special characters:
	// ! @ # $ % ^ & * ( ) ` ~ - + = [ ] { } ; ’ : " ' . / < > | \ ? _
	allSpecialCharsPw := "Abc123!@#$%^&*()`~-+=[]{};’:\"'./<>|\\?_"

	if err := ValidateAppliancePassword(allSpecialCharsPw); err != nil {
		t.Fatalf("ValidateAppliancePassword failed on valid K2873 password: %v", err)
	}

	// Verify Basic Auth serialization & deserialization with all 32 K2873 characters
	c := &Client{
		Username: "admin",
		Password: allSpecialCharsPw,
	}
	req, err := http.NewRequest(http.MethodGet, "https://10.1.1.4/mgmt/tm/sys/ready", nil)
	if err != nil {
		t.Fatalf("http.NewRequest failed: %v", err)
	}
	c.setAuth(req)

	authHdr := req.Header.Get("Authorization")
	if !strings.HasPrefix(authHdr, "Basic ") {
		t.Fatalf("expected Basic auth header, got %q", authHdr)
	}
	rawEncoded := strings.TrimPrefix(authHdr, "Basic ")
	decodedBytes, err := base64.StdEncoding.DecodeString(rawEncoded)
	if err != nil {
		t.Fatalf("failed to decode base64 auth header: %v", err)
	}
	expectedAuth := "admin:" + allSpecialCharsPw
	if string(decodedBytes) != expectedAuth {
		t.Fatalf("decoded auth mismatch:\n got:  %q\n want: %q", string(decodedBytes), expectedAuth)
	}

	// Verify also with PasswordBytes
	cBytes := &Client{
		Username:      "admin",
		PasswordBytes: []byte(allSpecialCharsPw),
	}
	req2, err := http.NewRequest(http.MethodGet, "https://10.1.1.4/mgmt/tm/sys/ready", nil)
	if err != nil {
		t.Fatalf("http.NewRequest failed: %v", err)
	}
	cBytes.setAuth(req2)
	authHdr2 := req2.Header.Get("Authorization")
	decodedBytes2, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authHdr2, "Basic "))
	if err != nil {
		t.Fatalf("failed to decode base64 auth header with PasswordBytes: %v", err)
	}
	if string(decodedBytes2) != expectedAuth {
		t.Fatalf("decoded auth with PasswordBytes mismatch:\n got:  %q\n want: %q", string(decodedBytes2), expectedAuth)
	}

	// Verify NewClientWithOptions enforces password validation
	_, err = NewClientWithOptions(ClientOptions{
		Host:     "10.1.1.4",
		Username: "admin",
		Password: "invalid,password",
	})
	if err == nil {
		t.Fatalf("expected NewClientWithOptions to reject password with comma")
	}

	_, err = NewClientWithOptions(ClientOptions{
		Host:          "10.1.1.4",
		Username:      "admin",
		PasswordBytes: []byte("invalid,password"),
	})
	if err == nil {
		t.Fatalf("expected NewClientWithOptions to reject passwordBytes with comma")
	}

	// Verify rejected passwords and ensure no secret leakage in error messages
	tooLongPw := strings.Repeat("a", 256)
	invalidTestCases := []struct {
		name string
		pw   string
	}{
		{"empty", ""},
		{"too long", tooLongPw},
		{"space", "abc def"},
		{"leading space", " abc"},
		{"trailing space", "abc "},
		{"tab", "abc\tdef"},
		{"newline", "abc\ndef"},
		{"carriage return", "abc\rdef"},
		{"null control char", "abc\x00def"},
		{"del control char", "abc\x7fdef"},
		{"comma", "abc,def"},
		{"unsupported unicode", "abc\u00a9def"},
	}

	for _, tc := range invalidTestCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAppliancePassword(tc.pw)
			if err == nil {
				t.Fatalf("expected error for invalid password %q, got nil", tc.name)
			}
			// CRITICAL: verify password or substring "abc" is never leaked in error
			if tc.pw != "" && strings.Contains(err.Error(), "abc") {
				t.Errorf("secret leaked in error message for case %q: %v", tc.name, err)
			}
		})
	}
}

func TestClientStringAndGoString(t *testing.T) {
	var nilClient *Client
	if nilClient.String() != "<nil>" {
		t.Errorf("nil Client.String() = %q, want <nil>", nilClient.String())
	}
	if nilClient.GoString() != "<nil>" {
		t.Errorf("nil Client.GoString() = %q, want <nil>", nilClient.GoString())
	}

	c := NewClient("10.1.1.4", 443, "admin", "supersecret")
	if strings.Contains(c.String(), "supersecret") {
		t.Errorf("Client.String() leaked password: %s", c.String())
	}
	if !strings.Contains(c.String(), "[REDACTED]") {
		t.Errorf("Client.String() missing [REDACTED]: %s", c.String())
	}
	if c.GoString() != c.String() {
		t.Errorf("GoString() != String()")
	}

	cEmpty := NewClient("10.1.1.4", 443, "admin", "")
	if !strings.Contains(cEmpty.String(), "[EMPTY]") {
		t.Errorf("Client.String() missing [EMPTY]: %s", cEmpty.String())
	}
}

func TestQKViewTaskLifecycle(t *testing.T) {
	queryCount := 0
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/mgmt/cm/autodeploy/qkview" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"task-123","name":"test.qkview","status":"IN_PROGRESS"}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/mgmt/cm/autodeploy/qkview/task-123" {
			queryCount++
			if queryCount == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"task-123","status":"IN_PROGRESS"}`))
			} else {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"task-123","status":"SUCCEEDED"}`))
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	task, err := c.CreateQKViewTask(context.Background(), "test.qkview")
	if err != nil {
		t.Fatalf("CreateQKViewTask failed: %v", err)
	}
	if task.ID != "task-123" {
		t.Errorf("got task ID %s, want task-123", task.ID)
	}

	taskQuery, err := c.QueryQKViewTask(context.Background(), "task-123")
	if err != nil {
		t.Fatalf("QueryQKViewTask failed: %v", err)
	}
	if taskQuery.Status != "IN_PROGRESS" {
		t.Errorf("got status %s, want IN_PROGRESS", taskQuery.Status)
	}

	taskDone, err := c.WaitForQKViewTask(context.Background(), "task-123", 10*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("WaitForQKViewTask failed: %v", err)
	}
	if taskDone.Status != "SUCCEEDED" {
		t.Errorf("got status %s, want SUCCEEDED", taskDone.Status)
	}
}

func TestGenerateAndDownloadQKView(t *testing.T) {
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/mgmt/tm/util/qkview" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"command":"run","status":"completed"}`))
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/cm/autodeploy/qkview-downloads/") {
			w.Header().Set("Content-Range", "bytes 0-11/12")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("fake-qkview!"))
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/cm/autodeploy/software-image-downloads/") {
			w.Header().Set("Content-Range", "bytes 0-8/9")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("fake-iso!"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	fn, err := c.GenerateQKView(context.Background(), "test.qkview", true)
	if err != nil {
		t.Fatalf("GenerateQKView failed: %v", err)
	}
	if fn != "test.qkview" {
		t.Errorf("got %s, want test.qkview", fn)
	}

	tmpDir := t.TempDir()
	localQkview := filepath.Join(tmpDir, "test.qkview")
	if err := c.DownloadQKView(context.Background(), "test.qkview", localQkview, nil); err != nil {
		t.Fatalf("DownloadQKView failed: %v", err)
	}
	data, _ := os.ReadFile(localQkview)
	if string(data) != "fake-qkview!" {
		t.Errorf("got %s, want fake-qkview!", string(data))
	}

	localISO := filepath.Join(tmpDir, "image.iso")
	if err := c.DownloadFile(context.Background(), "/shared/images/image.iso", localISO, nil); err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	isoData, _ := os.ReadFile(localISO)
	if string(isoData) != "fake-iso!" {
		t.Errorf("got %s, want fake-iso!", string(isoData))
	}

	localQkview2 := filepath.Join(tmpDir, "test2.qkview")
	if err := c.DownloadFile(context.Background(), "/var/tmp/qkviews/test2.qkview", localQkview2, nil); err != nil {
		t.Fatalf("DownloadFile qkview failed: %v", err)
	}

	localDirect := filepath.Join(tmpDir, "direct.iso")
	if err := c.DownloadFile(context.Background(), "/mgmt/cm/autodeploy/software-image-downloads/direct.iso", localDirect, nil); err != nil {
		t.Fatalf("DownloadFile direct mgmt failed: %v", err)
	}
}

func TestDownloadFilePathRouting(t *testing.T) {
	var requestCount atomic.Int32
	var lastPath atomic.Pointer[string]

	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		p := r.URL.Path
		lastPath.Store(&p)

		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/cm/autodeploy/qkview-downloads/") {
			w.Header().Set("Content-Range", "bytes 0-11/12")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("fake-qkview!"))
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/cm/autodeploy/software-image-downloads/") {
			w.Header().Set("Content-Range", "bytes 0-8/9")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("fake-iso!"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	tmpDir := t.TempDir()

	// 1. Verify /var/tmp/other.qkview returns an error mentioning /var/tmp/qkviews/ and --method scp WITHOUT hitting the mock server
	beforeCount := requestCount.Load()
	err := c.DownloadFile(context.Background(), "/var/tmp/other.qkview", filepath.Join(tmpDir, "other.qkview"), nil)
	if err == nil {
		t.Fatal("expected error for /var/tmp/other.qkview, got nil")
	}
	if !strings.Contains(err.Error(), "/var/tmp/qkviews/") || !strings.Contains(err.Error(), "--method scp") {
		t.Errorf("error %q does not mention '/var/tmp/qkviews/' and '--method scp'", err.Error())
	}
	if afterCount := requestCount.Load(); afterCount != beforeCount {
		t.Errorf("expected 0 requests to server, got %d", afterCount-beforeCount)
	}

	// 2. Verify /shared/images/sub/image.iso is similarly rejected WITHOUT hitting the mock server
	beforeCount = requestCount.Load()
	err = c.DownloadFile(context.Background(), "/shared/images/sub/image.iso", filepath.Join(tmpDir, "sub.iso"), nil)
	if err == nil {
		t.Fatal("expected error for /shared/images/sub/image.iso, got nil")
	}
	if !strings.Contains(err.Error(), "/shared/images/") || !strings.Contains(err.Error(), "--method scp") {
		t.Errorf("error %q does not mention '/shared/images/' and '--method scp'", err.Error())
	}
	if afterCount := requestCount.Load(); afterCount != beforeCount {
		t.Errorf("expected 0 requests to server, got %d", afterCount-beforeCount)
	}

	// 3. Verify uppercase /var/tmp/qkviews/UPPER.QKVIEW routes to the right endpoint
	err = c.DownloadFile(context.Background(), "/var/tmp/qkviews/UPPER.QKVIEW", filepath.Join(tmpDir, "UPPER.QKVIEW"), nil)
	if err != nil {
		t.Fatalf("DownloadFile /var/tmp/qkviews/UPPER.QKVIEW failed: %v", err)
	}
	if last := lastPath.Load(); last == nil || *last != "/mgmt/cm/autodeploy/qkview-downloads/UPPER.QKVIEW" {
		t.Errorf("expected path /mgmt/cm/autodeploy/qkview-downloads/UPPER.QKVIEW, got %v", last)
	}

	// 4. Verify uppercase /shared/images/UPPER.ISO routes to the right endpoint
	err = c.DownloadFile(context.Background(), "/shared/images/UPPER.ISO", filepath.Join(tmpDir, "UPPER.ISO"), nil)
	if err != nil {
		t.Fatalf("DownloadFile /shared/images/UPPER.ISO failed: %v", err)
	}
	if last := lastPath.Load(); last == nil || *last != "/mgmt/cm/autodeploy/software-image-downloads/UPPER.ISO" {
		t.Errorf("expected path /mgmt/cm/autodeploy/software-image-downloads/UPPER.ISO, got %v", last)
	}

	// 5. Verify relative filenames route properly
	err = c.DownloadFile(context.Background(), "rel.qkview", filepath.Join(tmpDir, "rel.qkview"), nil)
	if err != nil {
		t.Fatalf("DownloadFile rel.qkview failed: %v", err)
	}
	if last := lastPath.Load(); last == nil || *last != "/mgmt/cm/autodeploy/qkview-downloads/rel.qkview" {
		t.Errorf("expected path /mgmt/cm/autodeploy/qkview-downloads/rel.qkview, got %v", last)
	}

	err = c.DownloadFile(context.Background(), "rel.iso", filepath.Join(tmpDir, "rel.iso"), nil)
	if err != nil {
		t.Fatalf("DownloadFile rel.iso failed: %v", err)
	}
	if last := lastPath.Load(); last == nil || *last != "/mgmt/cm/autodeploy/software-image-downloads/rel.iso" {
		t.Errorf("expected path /mgmt/cm/autodeploy/software-image-downloads/rel.iso, got %v", last)
	}
}

func TestAcquireAuthTokenAndDoWithAuth(t *testing.T) {
	loginAttempts := 0
	readyAttempts := 0

	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mgmt/shared/authn/login" {
			loginAttempts++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"token": {"token": "bigiq-test-token-abcdef"}}`))
			return
		}
		if r.URL.Path == "/mgmt/tm/sys/ready" {
			readyAttempts++
			token := r.Header.Get("X-F5-Auth-Token")
			if token == "" {
				w.Header().Set("WWW-Authenticate", `Token realm="REST Framework"`)
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"code": 401, "message": "Basic auth disabled"}`))
				return
			}
			if token != "bigiq-test-token-abcdef" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"kind": "tm:sys:ready"}`))
			return
		}
		if r.URL.Path == "/mgmt/tm/sys/version" {
			token := r.Header.Get("X-F5-Auth-Token")
			if token != "bigiq-test-token-abcdef" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"entries": {"https://localhost/mgmt/tm/sys/version/0": {"nestedStats": {"entries": {"Product": {"description": "BIG-IQ"}}}}}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	c := NewClient(u.Hostname(), port, "admin", "secret")
	c.Scheme = "http"
	c.HTTPClient = server.Client()

	kind, err := c.CheckReadyWithKind(context.Background())
	if err != nil {
		t.Fatalf("CheckReadyWithKind failed: %v", err)
	}
	if kind != "BIG-IQ" {
		t.Errorf("expected BIG-IQ, got %q", kind)
	}
	if loginAttempts != 1 {
		t.Errorf("expected 1 login attempt, got %d", loginAttempts)
	}
	if readyAttempts != 2 {
		t.Errorf("expected 2 ready attempts (1 unauth + 1 with token), got %d", readyAttempts)
	}
	if string(c.authToken) != "bigiq-test-token-abcdef" {
		t.Errorf("expected auth token saved in client, got %s", string(c.authToken))
	}

	// Test Zero() clears token
	c.Zero()
	if len(c.authToken) != 0 {
		t.Errorf("expected Zero() to clear authToken, got %d bytes", len(c.authToken))
	}
}

func TestAcquireAuthTokenErrors(t *testing.T) {
	// Case 1: HTTP error
	s1 := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("invalid credentials"))
	}))
	defer s1.Close()

	u1, _ := url.Parse(s1.URL)
	port1, _ := strconv.Atoi(u1.Port())
	c1 := NewClient(u1.Hostname(), port1, "admin", "secret")
	c1.Scheme = "http"
	c1.HTTPClient = s1.Client()
	if err := c1.acquireAuthToken(context.Background()); err == nil {
		t.Errorf("expected error for 401 login, got nil")
	}

	// Case 2: empty token
	s2 := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"token": {"token": ""}}`))
	}))
	defer s2.Close()

	u2, _ := url.Parse(s2.URL)
	port2, _ := strconv.Atoi(u2.Port())
	c2 := NewClient(u2.Hostname(), port2, "admin", "secret")
	c2.Scheme = "http"
	c2.HTTPClient = s2.Client()
	if err := c2.acquireAuthToken(context.Background()); err == nil {
		t.Errorf("expected error for empty token, got nil")
	}
}

type pipeTLSEnv struct {
	Host        string
	CACertPath  string
	WrongCAPath string
	LeafPinHex  string
	WrongPinHex string
}

func defaultPipeDialer(ctx context.Context, network, addr string) (net.Conn, error) {
	pipeSSHMu.Lock()
	s, ok := pipeSSHServers[addr]
	pipeSSHMu.Unlock()
	if ok {
		c1, c2 := newBufferedConnPair()
		select {
		case s.conns <- c2:
			return c1, nil
		case <-s.done:
			c1.Close()
			c2.Close()
			return nil, net.ErrClosed
		case <-ctx.Done():
			c1.Close()
			c2.Close()
			return nil, ctx.Err()
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func startInMemoryPipeTLSServer(t *testing.T, handler http.Handler, selfSigned bool, dnsName string) pipeTLSEnv {
	t.Helper()
	client.ClearGlobalProxy()
	t.Cleanup(client.ClearGlobalProxy)
	t.Setenv("NO_PROXY", "*")
	for _, k := range []string{"MYF5_PROXY", "F5_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, "")
	}

	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed generating CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-bigip-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("failed creating CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("failed parsing CA cert: %v", err)
	}

	wrongCAPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed generating wrong CA key: %v", err)
	}
	wrongCADER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &wrongCAPriv.PublicKey, wrongCAPriv)
	if err != nil {
		t.Fatalf("failed creating wrong CA cert: %v", err)
	}

	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatalf("failed writing CA bundle: %v", err)
	}
	wrongCAPath := filepath.Join(tmpDir, "wrong-ca.pem")
	if err := os.WriteFile(wrongCAPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wrongCADER}), 0600); err != nil {
		t.Fatalf("failed writing wrong CA bundle: %v", err)
	}

	srvPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed generating server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var srvDER []byte
	if selfSigned {
		srvTmpl.BasicConstraintsValid = true
		srvDER, err = x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, &srvPriv.PublicKey, srvPriv)
	} else {
		srvDER, err = x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvPriv.PublicKey, caPriv)
	}
	if err != nil {
		t.Fatalf("failed creating server cert: %v", err)
	}
	srvKeyBytes, err := x509.MarshalECPrivateKey(srvPriv)
	if err != nil {
		t.Fatalf("failed marshaling server key: %v", err)
	}
	srvTLSCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyBytes}),
	)
	if err != nil {
		t.Fatalf("failed creating server TLS keypair: %v", err)
	}

	sum := sha256.Sum256(srvDER)
	leafPinHex := hex.EncodeToString(sum[:])

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvTLSCert},
		NextProtos:   []string{"http/1.1"},
	}

	targetAddr := net.JoinHostPort(dnsName, "443")
	client.SetDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != targetAddr {
			return defaultPipeDialer(ctx, network, addr)
		}
		c1, c2 := newBufferedConnPair()
		go func() {
			tlsConn := tls.Server(c2, tlsCfg)
			defer tlsConn.Close()
			req, err := http.ReadRequest(bufio.NewReader(tlsConn))
			if err != nil {
				return
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			resp := rec.Result()
			resp.Close = true
			_ = resp.Write(tlsConn)
		}()
		return c1, nil
	})
	t.Cleanup(func() {
		client.SetDialContext(defaultPipeDialer)
	})

	return pipeTLSEnv{
		Host:        dnsName,
		CACertPath:  caPath,
		WrongCAPath: wrongCAPath,
		LeafPinHex:  leafPinHex,
		WrongPinHex: strings.Repeat("0", 64),
	}
}

func TestNormalizeTLSPin(t *testing.T) {
	validHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	colonHex := "sha256:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"
	dashHex := "SHA-256:01-23-45-67-89-ab-cd-ef-01-23-45-67-89-ab-cd-ef-01-23-45-67-89-ab-cd-ef-01-23-45-67-89-ab-cd-ef"

	for _, raw := range []string{validHex, colonHex, dashHex, "  " + strings.ToUpper(validHex) + "  "} {
		sum, canon, err := NormalizeTLSPin(raw)
		if err != nil {
			t.Fatalf("NormalizeTLSPin(%q) failed: %v", raw, err)
		}
		if canon != validHex {
			t.Errorf("NormalizeTLSPin(%q) canon = %q, want %q", raw, canon, validHex)
		}
		if hex.EncodeToString(sum[:]) != validHex {
			t.Errorf("NormalizeTLSPin(%q) bytes mismatch", raw)
		}
	}

	invalid := []string{
		"",
		"   ",
		"sha256:",
		"abcd",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("z", 64),
	}
	for _, raw := range invalid {
		if _, _, err := NormalizeTLSPin(raw); err == nil {
			t.Errorf("NormalizeTLSPin(%q) expected error, got nil", raw)
		}
	}
}

func TestNewClientWithOptions_TLSPinAndCACert(t *testing.T) {
	var seenUA atomic.Value
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUA.Store(r.Header.Get("User-Agent"))
		if r.URL.Path == "/mgmt/tm/sys/ready" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"kind":"tm:sys:ready"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	t.Run("valid pin succeeds over self-signed TLS and sends 1.2.0 User-Agent", func(t *testing.T) {
		env := startInMemoryPipeTLSServer(t, handler, true, "bigip-pin.lab")
		t.Setenv("MYF5_STRICT_APPLIANCE_TLS", "1")
		c, err := NewClientWithOptions(ClientOptions{
			Host:          env.Host,
			Username:      "admin",
			Password:      "ValidPass123",
			SkipTLSVerify: false,
			TLSPinSHA256:  "sha256:" + env.LeafPinHex,
		})
		if err != nil {
			t.Fatalf("NewClientWithOptions failed: %v", err)
		}
		defer c.Zero()

		kind, err := c.CheckReadyWithKind(context.Background())
		if err != nil {
			t.Fatalf("CheckReadyWithKind with valid pin failed: %v", err)
		}
		if kind != "BIG-IP" {
			t.Errorf("got kind %q, want BIG-IP", kind)
		}
		if ua, _ := seenUA.Load().(string); ua != "myf5-cli-go/1.2.0" {
			t.Errorf("User-Agent = %q, want myf5-cli-go/1.2.0", ua)
		}
	})

	t.Run("wrong pin fails with ErrTLSPinMismatch even when SkipTLSVerify is true", func(t *testing.T) {
		env := startInMemoryPipeTLSServer(t, handler, true, "bigip-badpin.lab")
		c, err := NewClientWithOptions(ClientOptions{
			Host:          env.Host,
			Username:      "admin",
			Password:      "ValidPass123",
			SkipTLSVerify: true,
			TLSPinSHA256:  env.WrongPinHex,
		})
		if err != nil {
			t.Fatalf("NewClientWithOptions failed: %v", err)
		}
		defer c.Zero()

		_, err = c.CheckReadyWithKind(context.Background())
		if !errors.Is(err, ErrTLSPinMismatch) {
			t.Fatalf("expected ErrTLSPinMismatch, got %v", err)
		}
	})

	t.Run("valid ca-cert passes and forces strict verification even if SkipTLSVerify is true", func(t *testing.T) {
		env := startInMemoryPipeTLSServer(t, handler, false, "bigip-ca.lab")
		c, err := NewClientWithOptions(ClientOptions{
			Host:          env.Host,
			Username:      "admin",
			Password:      "ValidPass123",
			SkipTLSVerify: true,
			CACertPath:    env.CACertPath,
		})
		if err != nil {
			t.Fatalf("NewClientWithOptions failed: %v", err)
		}
		defer c.Zero()

		kind, err := c.CheckReadyWithKind(context.Background())
		if err != nil {
			t.Fatalf("CheckReadyWithKind with valid ca-cert failed: %v", err)
		}
		if kind != "BIG-IP" {
			t.Errorf("got kind %q, want BIG-IP", kind)
		}
	})

	t.Run("untrusted cert fails with wrong ca-cert, SkipTLSVerify false, or MYF5_STRICT_APPLIANCE_TLS=1", func(t *testing.T) {
		env := startInMemoryPipeTLSServer(t, handler, true, "bigip-untrusted.lab")

		// 1. Wrong CA cert
		cWrongCA, err := NewClientWithOptions(ClientOptions{
			Host:          env.Host,
			Username:      "admin",
			Password:      "ValidPass123",
			SkipTLSVerify: true,
			CACertPath:    env.WrongCAPath,
		})
		if err != nil {
			t.Fatalf("NewClientWithOptions failed: %v", err)
		}
		defer cWrongCA.Zero()
		if _, err := cWrongCA.CheckReadyWithKind(context.Background()); err == nil {
			t.Fatal("expected error with wrong CA cert, got nil")
		}

		// 2. SkipTLSVerify: false
		cStrict, err := NewClientWithOptions(ClientOptions{
			Host:          env.Host,
			Username:      "admin",
			Password:      "ValidPass123",
			SkipTLSVerify: false,
		})
		if err != nil {
			t.Fatalf("NewClientWithOptions failed: %v", err)
		}
		defer cStrict.Zero()
		if _, err := cStrict.CheckReadyWithKind(context.Background()); err == nil {
			t.Fatal("expected error with SkipTLSVerify=false on self-signed cert, got nil")
		}

		// 3. SkipTLSVerify: true overridden by MYF5_STRICT_APPLIANCE_TLS=1
		t.Setenv("MYF5_STRICT_APPLIANCE_TLS", "1")
		cStrictEnv, err := NewClientWithOptions(ClientOptions{
			Host:          env.Host,
			Username:      "admin",
			Password:      "ValidPass123",
			SkipTLSVerify: true,
		})
		if err != nil {
			t.Fatalf("NewClientWithOptions failed: %v", err)
		}
		defer cStrictEnv.Zero()
		if _, err := cStrictEnv.CheckReadyWithKind(context.Background()); err == nil {
			t.Fatal("expected error with MYF5_STRICT_APPLIANCE_TLS=1 on self-signed cert, got nil")
		}
	})

	t.Run("invalid CACertPath or TLSPinSHA256 rejected on construction", func(t *testing.T) {
		if _, err := NewClientWithOptions(ClientOptions{
			Host:       "10.1.1.4",
			CACertPath: filepath.Join(t.TempDir(), "missing.pem"),
		}); err == nil {
			t.Fatal("expected error for missing CA cert path")
		}

		badPEM := filepath.Join(t.TempDir(), "not-a-cert.pem")
		if err := os.WriteFile(badPEM, []byte("not pem data"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewClientWithOptions(ClientOptions{
			Host:       "10.1.1.4",
			CACertPath: badPEM,
		}); err == nil {
			t.Fatal("expected error for invalid PEM CA cert")
		}

		if _, err := NewClientWithOptions(ClientOptions{
			Host:         "10.1.1.4",
			TLSPinSHA256: "not-hex",
		}); err == nil {
			t.Fatal("expected error for invalid TLS pin")
		}
	})
}
