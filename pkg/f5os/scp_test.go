package f5os

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func generateSSHHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey failed: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey failed: %v", err)
	}
	return signer
}

func TestSCP_StrictHostKeyVerificationByDefault(t *testing.T) {
	t.Setenv("F5OS_KNOWN_HOSTS", "")
	t.Setenv("MYF5_SSH_KNOWN_HOSTS", "")
	t.Setenv("MYF5_INSECURE_IGNORE_HOST_KEY", "")
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	goodSigner := generateSSHHostSigner(t)
	rogueSigner := generateSSHHostSigner(t)

	// 1. No known_hosts file -> BuildSSHClientConfig MUST fail closed by default
	if _, err := BuildSSHClientConfig(SCPOptions{
		Host:     "127.0.0.1",
		Username: "admin",
		Password: "SecretPass123",
	}); err == nil {
		t.Fatal("expected BuildSSHClientConfig to fail closed when no known_hosts exists and InsecureIgnoreHostKey is false")
	}

	var passwordSent atomic.Bool
	serverCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			passwordSent.Store(true)
			if c.User() == "admin" && string(pass) == "SecretPass123" {
				return nil, nil
			}
			return nil, fmt.Errorf("rejected")
		},
	}
	serverCfg.AddHostKey(goodSigner)

	listener, port := newMemListenerAt("127.0.0.1", 0)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, serverCfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.UnknownChannelType, "test")
				}
			}(conn)
		}
	}()

	tmpDir := t.TempDir()
	hostEntry := knownhosts.Normalize(fmt.Sprintf("127.0.0.1:%d", port))

	goodKH := filepath.Join(tmpDir, "good_known_hosts")
	if err := os.WriteFile(goodKH, []byte(knownhosts.Line([]string{hostEntry}, goodSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mismatchKH := filepath.Join(tmpDir, "mismatch_known_hosts")
	if err := os.WriteFile(mismatchKH, []byte(knownhosts.Line([]string{hostEntry}, rogueSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	unknownKH := filepath.Join(tmpDir, "unknown_known_hosts")
	if err := os.WriteFile(unknownKH, []byte(knownhosts.Line([]string{"192.0.2.55"}, goodSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 2. Mismatched host key rejected BEFORE password sent
	passwordSent.Store(false)
	if _, _, err := dialF5OSSSH(context.Background(), SCPOptions{
		Host:           "127.0.0.1",
		Port:           port,
		Username:       "admin",
		Password:       "SecretPass123",
		KnownHostsPath: mismatchKH,
	}); err == nil || !strings.Contains(err.Error(), "SSH host-key verification failed") {
		t.Fatalf("expected host-key failure for mismatched key, got: %v", err)
	}
	if passwordSent.Load() {
		t.Fatal("SECURITY BUG: password transmitted despite host-key mismatch")
	}

	// 3. Unknown host key rejected BEFORE password sent
	passwordSent.Store(false)
	if _, _, err := dialF5OSSSH(context.Background(), SCPOptions{
		Host:           "127.0.0.1",
		Port:           port,
		Username:       "admin",
		Password:       "SecretPass123",
		KnownHostsPath: unknownKH,
	}); err == nil || !strings.Contains(err.Error(), "SSH host-key verification failed") {
		t.Fatalf("expected host-key failure for unknown key, got: %v", err)
	}
	if passwordSent.Load() {
		t.Fatal("SECURITY BUG: password transmitted despite unknown host key")
	}

	// 4. Matching known_hosts succeeds
	cl, _, err := dialF5OSSSH(context.Background(), SCPOptions{
		Host:           "127.0.0.1",
		Port:           port,
		Username:       "admin",
		Password:       "SecretPass123",
		KnownHostsPath: goodKH,
	})
	if err != nil {
		t.Fatalf("expected matching known_hosts to succeed, got: %v", err)
	}
	_ = cl.Close()

	// 5. Explicit InsecureIgnoreHostKey allows connection without known_hosts
	clInsec, _, err := dialF5OSSSH(context.Background(), SCPOptions{
		Host:                  "127.0.0.1",
		Port:                  port,
		Username:              "admin",
		Password:              "SecretPass123",
		InsecureIgnoreHostKey: true,
	})
	if err != nil {
		t.Fatalf("expected explicit InsecureIgnoreHostKey to succeed, got: %v", err)
	}
	_ = clInsec.Close()
}

func TestSCP_UploadImagesMapping_DownloadQKView_AndConfDInfo(t *testing.T) {
	signer := generateSSHHostSigner(t)

	var (
		mu              sync.Mutex
		gotUploadCmd    string
		gotUploadBody   []byte
		gotDownloadCmd  string
		downloadPayload = []byte("f5os-scp-qkview-payload-bytes")
	)

	serverCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "admin" && string(pass) == "SecretPass123" {
				return nil, nil
			}
			return nil, fmt.Errorf("rejected")
		},
	}
	serverCfg.AddHostKey(signer)

	listener, port := newMemListenerAt("127.0.0.1", 0)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			nConn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, serverCfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)

				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, requests, err := newCh.Accept()
					if err != nil {
						return
					}
					go func(ch ssh.Channel, in <-chan *ssh.Request) {
						defer ch.Close()
						rd := bufio.NewReader(ch)
						for req := range in {
							switch req.Type {
							case "exec":
								_ = req.Reply(true, nil)
								cmd := ""
								if len(req.Payload) >= 4 {
									cmd = string(req.Payload[4:])
								}
								if strings.HasPrefix(cmd, "scp -t ") {
									mu.Lock()
									gotUploadCmd = cmd
									mu.Unlock()
									_, _ = ch.Write([]byte{0})
									hdr, err := rd.ReadString('\n')
									if err != nil {
										return
									}
									fields := strings.Fields(hdr)
									if len(fields) >= 2 {
										sz, _ := strconv.ParseInt(fields[1], 10, 64)
										_, _ = ch.Write([]byte{0})
										body := make([]byte, sz)
										_, _ = io.ReadFull(rd, body)
										mu.Lock()
										gotUploadBody = body
										mu.Unlock()
										_, _ = rd.ReadByte()
										_, _ = ch.Write([]byte{0})
									}
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
									return
								}
								if strings.HasPrefix(cmd, "scp -f ") {
									mu.Lock()
									gotDownloadCmd = cmd
									mu.Unlock()
									_, _ = rd.ReadByte()
									_, _ = ch.Write([]byte(fmt.Sprintf("C0644 %d probe.tgz\n", len(downloadPayload))))
									_, _ = rd.ReadByte()
									_, _ = ch.Write(downloadPayload)
									_, _ = ch.Write([]byte{0})
									_, _ = rd.ReadByte()
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
									return
								}
								_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 1})
								return
							case "shell":
								_ = req.Reply(true, nil)
								_, _ = io.ReadAll(ch)
								_, _ = ch.Write([]byte(
									"system version service-version 1.8.2-28311\n" +
										"system version blade-os-version 1.8.2-28311\n" +
										"system state partition-name newPartition\n" +
										"system state partition-id 2\n" +
										"components component blade-1\n" +
										"  serial-no bld425892s\n",
								))
								_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								return
							default:
								_ = req.Reply(false, nil)
							}
						}
					}(ch, requests)
				}
			}(nConn)
		}
	}()

	khFile := filepath.Join(t.TempDir(), "known_hosts")
	hostEntry := knownhosts.Normalize(fmt.Sprintf("127.0.0.1:%d", port))
	if err := os.WriteFile(khFile, []byte(knownhosts.Line([]string{hostEntry}, signer.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	opts := SCPOptions{
		Host:           "127.0.0.1",
		Port:           port,
		Username:       "admin",
		Password:       "SecretPass123",
		KnownHostsPath: khFile,
		Timeout:        5 * time.Second,
	}

	// 1. SCPUpload maps "images/" on VELOS partition to UPPERCASE "IMAGES"
	upFile := filepath.Join(t.TempDir(), "BIGIP-17.1.tar.bundle")
	upContent := []byte("bundle-stream-bytes")
	if err := os.WriteFile(upFile, upContent, 0600); err != nil {
		t.Fatal(err)
	}
	destPath, err := SCPUpload(context.Background(), upFile, "images/", RoleVELOSPartition, opts, nil)
	if err != nil {
		t.Fatalf("SCPUpload failed: %v", err)
	}
	if destPath != "IMAGES/BIGIP-17.1.tar.bundle" {
		t.Errorf("expected IMAGES/BIGIP-17.1.tar.bundle, got %q", destPath)
	}
	mu.Lock()
	if gotUploadCmd != "scp -t IMAGES" {
		t.Errorf("expected remote command 'scp -t IMAGES', got %q", gotUploadCmd)
	}
	if !bytes.Equal(gotUploadBody, upContent) {
		t.Errorf("uploaded body mismatch")
	}
	mu.Unlock()

	// 2. SCPDownload maps "diags/shared/probe.tgz" -> lowercase "diags/shared/qkview/probe.tgz" and writes 0600
	dlTarget := filepath.Join(t.TempDir(), "probe.tgz")
	saved, err := SCPDownload(context.Background(), "diags/shared/probe.tgz", dlTarget, opts, nil)
	if err != nil {
		t.Fatalf("SCPDownload failed: %v", err)
	}
	if saved != dlTarget {
		t.Errorf("expected saved %q, got %q", dlTarget, saved)
	}
	mu.Lock()
	if gotDownloadCmd != "scp -f diags/shared/qkview/probe.tgz" {
		t.Errorf("expected 'scp -f diags/shared/qkview/probe.tgz', got %q", gotDownloadCmd)
	}
	mu.Unlock()
	gotDL, err := os.ReadFile(dlTarget)
	if err != nil || !bytes.Equal(gotDL, downloadPayload) {
		t.Fatalf("downloaded file mismatch: err=%v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dlTarget)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Errorf("expected 0600 mode on SCP download, got %04o", fi.Mode().Perm())
		}
	}

	// 3. GetSystemInfoSSH via piped ConfD shell
	sshInfo, err := GetSystemInfoSSH(context.Background(), opts)
	if err != nil {
		t.Fatalf("GetSystemInfoSSH failed: %v", err)
	}
	if sshInfo.Role != RoleVELOSPartition || sshInfo.Version != "1.8.2-28311" || sshInfo.PreferredSerialNumber() != "bld425892s" {
		t.Errorf("unexpected ConfD SSH SystemInfo: %+v", sshInfo)
	}

	// 4. PushFileWithFailover & DownloadFileWithFailover auto-fallback from failing REST to SCP
	failOpts := TransferOptions{
		Method:         MethodAuto,
		Role:           RoleVELOSPartition,
		Port:           19999, // refuses REST connection
		SSHPort:        port,
		Username:       "admin",
		Password:       "SecretPass123",
		KnownHostsPath: khFile,
		Timeout:        5 * time.Second,
	}
	defer failOpts.Zero()

	var loggedFailover bool
	pRes, methodUsed, err := PushFileWithFailover(context.Background(), "127.0.0.1", upFile, failOpts, func(format string, args ...any) {
		loggedFailover = true
	}, nil)
	if err != nil || methodUsed != MethodSCP || !loggedFailover || pRes != "IMAGES/BIGIP-17.1.tar.bundle" {
		t.Fatalf("PushFileWithFailover fallback unexpected: path=%q method=%q logged=%v err=%v", pRes, methodUsed, loggedFailover, err)
	}

	dlTarget2 := filepath.Join(t.TempDir(), "fallback.tgz")
	dlRes, dlMethod, err := DownloadQKViewWithFailover(context.Background(), "127.0.0.1", "partition2-2:probe.tgz", dlTarget2, failOpts, nil, nil)
	if err != nil || dlMethod != MethodSCP || dlRes != dlTarget2 {
		t.Fatalf("DownloadQKViewWithFailover fallback unexpected: path=%q method=%q err=%v", dlRes, dlMethod, err)
	}

	// 5. SCPOptions String/GoString redaction & Zero
	s := opts.String()
	if strings.Contains(s, "SecretPass123") || !strings.Contains(s, "Password: [REDACTED]") {
		t.Errorf("SCPOptions.String() leaked secret: %s", s)
	}
	opts.PasswordBytes = []byte("SecretPass123")
	bufRef := opts.PasswordBytes
	opts.Zero()
	for i, b := range bufRef {
		if b != 0 {
			t.Fatalf("SCPOptions.PasswordBytes[%d] not scrubbed", i)
		}
	}
}
