package bigip

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"myf5-cli/pkg/client"
)

func TestCleanSSHHost(t *testing.T) {
	tests := []struct {
		input        string
		expectedHost string
		expectedPort int
	}{
		{"10.1.1.4", "10.1.1.4", 22},
		{"https://10.1.1.4/", "10.1.1.4", 22},
		{"http://192.168.1.10:8022", "192.168.1.10", 8022},
		{"ssh://appliance.lab.local:2222/", "appliance.lab.local", 2222},
		{"[::1]:2222", "::1", 2222},
		{"[2001:db8::1]", "2001:db8::1", 22},
		{"2001:db8::1", "2001:db8::1", 22},
		{"[2001:db8::1]:2222", "2001:db8::1", 2222},
		{"ssh://[2001:db8::1]:2222/", "2001:db8::1", 2222},
		{"https://[2001:db8::1]/", "2001:db8::1", 22},
	}

	for _, tt := range tests {
		h, p := CleanSSHHost(tt.input)
		if h != tt.expectedHost || p != tt.expectedPort {
			t.Errorf("CleanSSHHost(%q) = (%q, %d), expected (%q, %d)", tt.input, h, p, tt.expectedHost, tt.expectedPort)
		}
	}
}

func TestCheckAck(t *testing.T) {
	// Success ack (0)
	bufSuccess := bufio.NewReader(bytes.NewReader([]byte{0}))
	if err := checkAck(bufSuccess); err != nil {
		t.Errorf("expected nil error on 0 ack, got: %v", err)
	}

	// Warning ack (1)
	bufWarn := bufio.NewReader(bytes.NewReader([]byte{1, 'p', 'e', 'r', 'm', 'i', 's', 's', 'i', 'o', 'n', ' ', 'd', 'e', 'n', 'i', 'e', 'd', '\n'}))
	if err := checkAck(bufWarn); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("expected permission denied error, got: %v", err)
	}

	// Fatal error ack (2)
	bufFatal := bufio.NewReader(bytes.NewReader([]byte{2, 'f', 'a', 't', 'a', 'l', '\n'}))
	if err := checkAck(bufFatal); err == nil || !strings.Contains(err.Error(), "fatal") {
		t.Errorf("expected fatal error, got: %v", err)
	}
}

func TestBuildSSHClientConfig(t *testing.T) {
	// No auth should return error
	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "")
	t.Setenv("MYF5_SSH_KNOWN_HOSTS", "")
	_, err := BuildSSHClientConfig(SCPOptions{
		Host:     "127.0.0.1",
		Username: "admin",
		KeyPath:  "/nonexistent/key.pem",
	})
	if err == nil {
		t.Errorf("expected error with missing key file, got nil")
	}

	// Invalid username
	_, err = BuildSSHClientConfig(SCPOptions{
		Host:     "127.0.0.1",
		Username: "admin;rm",
		Password: "testpassword",
	})
	if err == nil {
		t.Errorf("expected error with invalid username, got nil")
	}

	// Invalid password
	_, err = BuildSSHClientConfig(SCPOptions{
		Host:     "127.0.0.1",
		Username: "admin",
		Password: "test password",
	})
	if err == nil {
		t.Errorf("expected error with invalid password, got nil")
	}

	// Password auth
	cfg, err := BuildSSHClientConfig(SCPOptions{
		Host:     "127.0.0.1",
		Username: "admin",
		Password: "testpassword",
	})
	if err != nil {
		t.Fatalf("expected valid config with password, got: %v", err)
	}
	if cfg.User != "admin" {
		t.Errorf("expected user 'admin', got %q", cfg.User)
	}
	if len(cfg.Auth) == 0 {
		t.Errorf("expected auth methods to be present")
	}

	// PasswordBytes auth
	cfgBytes, err := BuildSSHClientConfig(SCPOptions{
		Host:          "127.0.0.1",
		Username:      "admin",
		PasswordBytes: []byte("testpassword"),
	})
	if err != nil || len(cfgBytes.Auth) == 0 {
		t.Fatalf("expected valid config with passwordBytes, got: %v", err)
	}

	// KeyPath auth
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	keyFile := filepath.Join(t.TempDir(), "id_test")
	if err := os.WriteFile(keyFile, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}

	cfgKey, err := BuildSSHClientConfig(SCPOptions{
		Host:     "127.0.0.1",
		Username: "admin",
		KeyPath:  keyFile,
	})
	if err != nil || len(cfgKey.Auth) == 0 {
		t.Fatalf("expected valid config with keyPath, got: %v", err)
	}
}

func TestSCPUploadMockServer(t *testing.T) {
	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "")
	t.Setenv("MYF5_SSH_KNOWN_HOSTS", "")
	// 1. Generate SSH server host key
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed generating ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("failed creating signer: %v", err)
	}

	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "admin" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, fmt.Errorf("public key rejected")
		},
	}
	serverConfig.AddHostKey(signer)

	listener, port := newPipeSSHServer()
	defer listener.Close()

	var receivedHeader string
	var receivedBody []byte

	// Handle incoming SSH connection in goroutine
	serverErrCh := make(chan error, 1)
	go func() {
		tcpConn, err := listener.Accept()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer tcpConn.Close()

		sshConn, chans, reqs, err := ssh.NewServerConn(tcpConn, serverConfig)
		if err != nil {
			serverErrCh <- err
			return
		}
		defer sshConn.Close()

		go ssh.DiscardRequests(reqs)

		for newChannel := range chans {
			if newChannel.ChannelType() != "session" {
				_ = newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
				continue
			}
			channel, requests, err := newChannel.Accept()
			if err != nil {
				serverErrCh <- err
				return
			}
			defer channel.Close()

			go func(in <-chan *ssh.Request) {
				for req := range in {
					switch req.Type {
					case "exec":
						_ = req.Reply(true, nil)
						// Step 1: Send ready ack (0)
						_, _ = channel.Write([]byte{0})

						// Step 2: Read file header line
						reader := bufio.NewReader(channel)
						hdr, err := reader.ReadString('\n')
						if err != nil {
							serverErrCh <- err
							return
						}
						receivedHeader = hdr

						// Parse length from header (e.g. "C0644 14 test.txt\n")
						parts := strings.Fields(hdr)
						if len(parts) >= 2 {
							length, _ := strconv.ParseInt(parts[1], 10, 64)

							// Step 3: Send header ack (0)
							_, _ = channel.Write([]byte{0})

							// Step 4: Read content
							bodyBuf := make([]byte, length)
							_, _ = io.ReadFull(reader, bodyBuf)
							receivedBody = bodyBuf

							// Step 5: Read EOF null byte
							_, _ = reader.ReadByte()

							// Step 6: Send final ack (0)
							_, _ = channel.Write([]byte{0})
						}
						_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						_ = channel.Close()
						serverErrCh <- nil
						return
					default:
						_ = req.Reply(false, nil)
					}
				}
			}(requests)
		}
	}()

	// Create test file to upload
	tmpFile := filepath.Join(t.TempDir(), "test-file.zip")
	testContent := []byte("hello-f5-tmos!")
	if err := os.WriteFile(tmpFile, testContent, 0644); err != nil {
		t.Fatalf("failed to create tmp file: %v", err)
	}

	opts := SCPOptions{
		Host:     "127.0.0.1",
		Port:     port,
		Username: "admin",
		Password: "secret",
		Timeout:  5 * time.Second,
	}

	var progressCalled bool
	destPath, err := SCPUpload(context.Background(), tmpFile, "/var/tmp", opts, func(transferred, total int64) {
		progressCalled = true
	})
	if err != nil {
		t.Fatalf("SCPUpload failed: %v", err)
	}

	// Verify server error
	select {
	case sErr := <-serverErrCh:
		if sErr != nil {
			t.Fatalf("server returned error: %v", sErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for server")
	}

	expectedDest := "/var/tmp/test-file.zip"
	if destPath != expectedDest {
		t.Errorf("expected destPath %q, got %q", expectedDest, destPath)
	}

	if !strings.HasPrefix(receivedHeader, "C0644 14 test-file.zip") && !strings.HasPrefix(receivedHeader, "C0666 14 test-file.zip") {
		t.Errorf("unexpected scp header: %q", receivedHeader)
	}

	if string(receivedBody) != string(testContent) {
		t.Errorf("expected body %q, got %q", string(testContent), string(receivedBody))
	}

	if !progressCalled {
		t.Errorf("expected progress callback to be invoked")
	}
}

func TestSCPDownloadMockServer(t *testing.T) {
	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "")
	t.Setenv("MYF5_SSH_KNOWN_HOSTS", "")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed generating ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("failed creating signer: %v", err)
	}

	testPayload := []byte("downloadable-remote-tmos-content-12345")
	serverErrCh := make(chan error, 1)

	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "admin" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	serverConfig.AddHostKey(signer)

	listener, port := newPipeSSHServer()
	defer listener.Close()

	go func() {
		nConn, err := listener.Accept()
		if err != nil {
			return
		}
		defer nConn.Close()

		sConn, chans, reqs, err := ssh.NewServerConn(nConn, serverConfig)
		if err != nil {
			serverErrCh <- err
			return
		}
		defer sConn.Close()
		go ssh.DiscardRequests(reqs)

		for newChannel := range chans {
			if newChannel.ChannelType() != "session" {
				_ = newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
				continue
			}
			channel, requests, err := newChannel.Accept()
			if err != nil {
				serverErrCh <- err
				return
			}

			go func(reqs <-chan *ssh.Request) {
				defer channel.Close()
				reader := bufio.NewReader(channel)
				for req := range reqs {
					switch req.Type {
					case "exec":
						_ = req.Reply(true, nil)
						cmd := string(req.Payload[4:])
						if strings.HasPrefix(cmd, "scp -f") {
							// Step 1: Wait for initial client 0 byte
							initByte, _ := reader.ReadByte()
							if initByte != 0 {
								serverErrCh <- fmt.Errorf("expected initial 0 byte, got: %d", initByte)
								return
							}

							// Step 2: Send file header
							header := fmt.Sprintf("C0644 %d remote-file.txt\n", len(testPayload))
							_, _ = channel.Write([]byte(header))

							// Step 3: Wait for client ack
							ack1, _ := reader.ReadByte()
							if ack1 != 0 {
								serverErrCh <- fmt.Errorf("expected client ack 0, got: %d", ack1)
								return
							}

							// Step 4: Send file content
							_, _ = channel.Write(testPayload)

							// Step 5: Send server EOF 0 byte
							_, _ = channel.Write([]byte{0})

							// Step 6: Wait for final client ack
							ack2, _ := reader.ReadByte()
							if ack2 != 0 {
								serverErrCh <- fmt.Errorf("expected client final ack 0, got: %d", ack2)
								return
							}
						}
						_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						serverErrCh <- nil
						return
					default:
						_ = req.Reply(false, nil)
					}
				}
			}(requests)
		}
	}()

	tempDir := t.TempDir()
	localTarget := filepath.Join(tempDir, "downloaded.iso")

	opts := SCPOptions{
		Host:     "127.0.0.1",
		Port:     port,
		Username: "admin",
		Password: "secret",
		Timeout:  5 * time.Second,
	}

	var progressCalled bool
	savedPath, err := SCPDownload(context.Background(), "/var/tmp/remote-file.iso", localTarget, opts, func(transferred, total int64) {
		progressCalled = true
	})
	if err != nil {
		t.Fatalf("SCPDownload failed: %v", err)
	}

	select {
	case sErr := <-serverErrCh:
		if sErr != nil {
			t.Fatalf("server returned error: %v", sErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for server")
	}

	if savedPath != localTarget {
		t.Errorf("expected savedPath %q, got %q", localTarget, savedPath)
	}

	data, err := os.ReadFile(localTarget)
	if err != nil {
		t.Fatalf("failed reading downloaded file: %v", err)
	}

	if string(data) != string(testPayload) {
		t.Errorf("expected downloaded data %q, got %q", string(testPayload), string(data))
	}

	if !progressCalled {
		t.Errorf("expected progress callback to be called")
	}
}

func TestQKViewSSHTmshFallback(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed generating ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("failed creating signer: %v", err)
	}

	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "admin" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected")
		},
	}
	serverConfig.AddHostKey(signer)

	listener, port := newPipeSSHServer()
	defer listener.Close()

	var (
		mu           sync.Mutex
		executedCmds []string
	)
	go func() {
		for {
			nConn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(conn, serverConfig)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)

				for newChannel := range chans {
					if newChannel.ChannelType() != "session" {
						_ = newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
						continue
					}
					channel, requests, err := newChannel.Accept()
					if err != nil {
						return
					}
					go func(ch ssh.Channel, in <-chan *ssh.Request) {
						defer ch.Close()
						for req := range in {
							if req.Type == "exec" && len(req.Payload) >= 4 {
								_ = req.Reply(true, nil)
								cmd := string(req.Payload[4:])
								mu.Lock()
								executedCmds = append(executedCmds, cmd)
								mu.Unlock()
								if strings.HasPrefix(cmd, "run util bash -c ") {
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								} else {
									// Simulate tmsh login shell rejecting raw bash commands
									_, _ = ch.Stderr().Write([]byte(`Syntax Error: unexpected argument "-f"` + "\n"))
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 1})
								}
								return
							}
							_ = req.Reply(false, nil)
						}
					}(channel, requests)
				}
			}(nConn)
		}
	}()

	opts := SCPOptions{
		Host:     "127.0.0.1",
		Port:     port,
		Username: "admin",
		Password: "secret",
		Timeout:  5 * time.Second,
	}
	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "")
	t.Setenv("MYF5_SSH_KNOWN_HOSTS", "")

	gotFile, err := GenerateQKViewSSH(t.Context(), opts, "test_tmsh.qkview", false, nil)
	if err != nil {
		t.Fatalf("GenerateQKViewSSH with tmsh fallback failed: %v", err)
	}
	if gotFile != "test_tmsh.qkview" {
		t.Errorf("expected filename test_tmsh.qkview, got %q", gotFile)
	}

	if err := DeleteQKViewSSH(t.Context(), opts, "test_tmsh.qkview"); err != nil {
		t.Fatalf("DeleteQKViewSSH with tmsh fallback failed: %v", err)
	}

	mu.Lock()
	count := len(executedCmds)
	mu.Unlock()
	if count != 4 {
		t.Fatalf("expected 4 SSH exec invocations (2 direct + 2 tmsh fallbacks), got %d", count)
	}
}

func TestBuildSSHClientConfig_KnownHostsVerification(t *testing.T) {
	t.Setenv("MYF5_INSECURE_IGNORE_HOST_KEY", "")
	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "")
	t.Setenv("MYF5_SSH_KNOWN_HOSTS", "")

	_, goodPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	goodSigner, err := ssh.NewSignerFromKey(goodPriv)
	if err != nil {
		t.Fatal(err)
	}

	_, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rogueSigner, err := ssh.NewSignerFromKey(roguePriv)
	if err != nil {
		t.Fatal(err)
	}

	var passwordSentMu sync.Mutex
	passwordSent := false

	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			passwordSentMu.Lock()
			passwordSent = true
			passwordSentMu.Unlock()
			if c.User() == "admin" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("rejected")
		},
	}
	serverConfig.AddHostKey(goodSigner)

	listener, port := newPipeSSHServer()
	defer listener.Close()

	go func() {
		for {
			nConn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sshConn, chans, reqs, err := ssh.NewServerConn(c, serverConfig)
				if err != nil {
					return
				}
				defer sshConn.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.UnknownChannelType, "handshake test only")
				}
			}(nConn)
		}
	}()

	tmpDir := t.TempDir()
	hostEntry := knownhosts.Normalize(fmt.Sprintf("127.0.0.1:%d", port))

	goodKH := filepath.Join(tmpDir, "known_hosts_good")
	if err := os.WriteFile(goodKH, []byte(knownhosts.Line([]string{hostEntry}, goodSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mismatchKH := filepath.Join(tmpDir, "known_hosts_mismatch")
	if err := os.WriteFile(mismatchKH, []byte(knownhosts.Line([]string{hostEntry}, rogueSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	unknownKH := filepath.Join(tmpDir, "known_hosts_other")
	if err := os.WriteFile(unknownKH, []byte(knownhosts.Line([]string{"192.0.2.99"}, goodSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	dialSSHTest := func(opts SCPOptions) (*ssh.Client, error) {
		cfg, err := BuildSSHClientConfig(opts)
		if err != nil {
			return nil, err
		}
		target := net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port))
		rawConn, err := client.DialProxy(context.Background(), "tcp", target, nil)
		if err != nil {
			return nil, err
		}
		c, chans, reqs, err := ssh.NewClientConn(rawConn, target, cfg)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return ssh.NewClient(c, chans, reqs), nil
	}

	// 1. Matching host key succeeds and authenticates
	clientGood, err := dialSSHTest(SCPOptions{
		Host:           "127.0.0.1",
		Port:           port,
		Username:       "admin",
		Password:       "secret",
		KnownHostsPath: goodKH,
		Timeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatalf("expected SSH connection to succeed with matching known_hosts key, got: %v", err)
	}
	_ = clientGood.Close()

	// 2. Mismatched host key is rejected BEFORE password authentication is ever transmitted
	passwordSentMu.Lock()
	passwordSent = false
	passwordSentMu.Unlock()

	_, err = dialSSHTest(SCPOptions{
		Host:           "127.0.0.1",
		Port:           port,
		Username:       "admin",
		Password:       "secret",
		KnownHostsPath: mismatchKH,
		Timeout:        5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "SSH host-key verification failed") {
		t.Fatalf("expected SSH host-key verification failure for mismatched key, got: %v", err)
	}
	passwordSentMu.Lock()
	leakedOnMismatch := passwordSent
	passwordSentMu.Unlock()
	if leakedOnMismatch {
		t.Fatalf("SECURITY BUG: password was transmitted to SSH server despite host-key mismatch!")
	}

	// 3. Unknown host key is rejected when KnownHostsPath or MYF5_STRICT_HOST_KEY_CHECKING=1 is set
	passwordSentMu.Lock()
	passwordSent = false
	passwordSentMu.Unlock()

	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "1")
	t.Setenv("MYF5_SSH_KNOWN_HOSTS", unknownKH)
	_, err = dialSSHTest(SCPOptions{
		Host:     "127.0.0.1",
		Port:     port,
		Username: "admin",
		Password: "secret",
		Timeout:  5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "SSH host-key verification failed") {
		t.Fatalf("expected strict mode to reject unknown host key, got: %v", err)
	}
	passwordSentMu.Lock()
	leakedOnUnknown := passwordSent
	passwordSentMu.Unlock()
	if leakedOnUnknown {
		t.Fatalf("SECURITY BUG: password was transmitted to SSH server despite unknown host key in strict mode!")
	}

	// 4. Default ~/.ssh/known_hosts rejects recorded non-loopback key mismatch while allowing unrecorded lab host
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "")
	t.Setenv("MYF5_SSH_KNOWN_HOSTS", "")

	// Strict mode without any known_hosts file must fail fast in BuildSSHClientConfig
	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "1")
	if _, strictErr := BuildSSHClientConfig(SCPOptions{
		Host:     "198.51.100.42",
		Username: "admin",
		Password: "secret",
	}); strictErr == nil {
		t.Errorf("expected error when MYF5_STRICT_HOST_KEY_CHECKING=1 and no known_hosts file exists")
	}
	t.Setenv("MYF5_STRICT_HOST_KEY_CHECKING", "")

	dotSSH := filepath.Join(fakeHome, ".ssh")
	if err := os.MkdirAll(dotSSH, 0700); err != nil {
		t.Fatal(err)
	}
	defaultKH := filepath.Join(dotSSH, "known_hosts")
	if err := os.WriteFile(defaultKH, []byte(knownhosts.Line([]string{"198.51.100.42"}, goodSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfgDefault, err := BuildSSHClientConfig(SCPOptions{
		Host:     "198.51.100.42",
		Username: "admin",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("BuildSSHClientConfig with default ~/.ssh/known_hosts failed: %v", err)
	}
	remote42 := &net.TCPAddr{IP: net.ParseIP("198.51.100.42"), Port: 22}
	if err := cfgDefault.HostKeyCallback("198.51.100.42:22", remote42, rogueSigner.PublicKey()); err == nil || !strings.Contains(err.Error(), "SSH host-key mismatch") {
		t.Errorf("expected default ~/.ssh/known_hosts to reject mismatched key on 198.51.100.42, got: %v", err)
	}
	if err := cfgDefault.HostKeyCallback("198.51.100.42:22", remote42, goodSigner.PublicKey()); err != nil {
		t.Errorf("expected default ~/.ssh/known_hosts to accept matching key on 198.51.100.42, got: %v", err)
	}
	remoteUnrecorded := &net.TCPAddr{IP: net.ParseIP("198.51.100.99"), Port: 22}
	if err := cfgDefault.HostKeyCallback("198.51.100.99:22", remoteUnrecorded, rogueSigner.PublicKey()); err != nil {
		t.Errorf("expected unrecorded lab host 198.51.100.99 to be accepted when strict mode is off, got: %v", err)
	}
}

func TestBuildSSHClientConfig_RejectsZeroedPasswordBytesEvenWithPasswordString(t *testing.T) {
	zeroed := make([]byte, 16)
	_, err := BuildSSHClientConfig(SCPOptions{
		Host:          "127.0.0.1",
		Username:      "admin",
		Password:      "ValidPass123",
		PasswordBytes: zeroed,
	})
	if err == nil {
		t.Fatal("expected BuildSSHClientConfig to reject zeroed PasswordBytes even when Password string is valid")
	}
}
