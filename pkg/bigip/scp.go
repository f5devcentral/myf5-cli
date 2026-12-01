package bigip

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"myf5-cli/pkg/auth"
	"myf5-cli/pkg/client"
)

// SCPOptions specifies the SSH connection and authentication configuration for SCP file transfers.
type SCPOptions struct {
	Host                  string
	Port                  int
	Username              string
	Password              string
	PasswordBytes         []byte
	KeyPath               string
	Passphrase            string
	PassphraseBytes       []byte
	KnownHostsPath        string
	InsecureIgnoreHostKey bool
	HostKeyCallback       ssh.HostKeyCallback
	Timeout               time.Duration
}

// Zero securely scrubs password and passphrase bytes from RAM and clears secret string fields.
func (opts *SCPOptions) Zero() {
	if opts == nil {
		return
	}
	if len(opts.PasswordBytes) > 0 {
		auth.ZeroBytes(opts.PasswordBytes)
		opts.PasswordBytes = nil
	}
	if len(opts.PassphraseBytes) > 0 {
		auth.ZeroBytes(opts.PassphraseBytes)
		opts.PassphraseBytes = nil
	}
	opts.Password = ""
	opts.Passphrase = ""
}

// DefaultSCPTimeout is the default connection timeout for SSH dial operations.
const DefaultSCPTimeout = 30 * time.Second

// CleanSSHHost strips URI schemes, ports, brackets, and trailing slashes from a host string.
// It returns a normalized hostname or IP (without IPv6 brackets) suitable for net.JoinHostPort.
func CleanSSHHost(rawHost string) (string, int) {
	_, host, port, _, err := ParseAndValidateApplianceHost(rawHost, 22)
	if err == nil {
		return host, port
	}

	host = strings.TrimSpace(rawHost)
	port = 22
	if strings.HasPrefix(host, "http://") {
		host = strings.TrimPrefix(host, "http://")
	} else if strings.HasPrefix(host, "https://") {
		host = strings.TrimPrefix(host, "https://")
	} else if strings.HasPrefix(host, "ssh://") {
		host = strings.TrimPrefix(host, "ssh://")
	}
	host = strings.TrimRight(host, "/")

	if h, pStr, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
		if p, atoiErr := strconv.Atoi(pStr); atoiErr == nil && p > 0 {
			port = p
		}
	}
	host = strings.Trim(host, "[]")
	return host, port
}

// BuildSSHClientConfig creates an ssh.ClientConfig resolving keys, agent, and password auth.
func BuildSSHClientConfig(opts SCPOptions) (*ssh.ClientConfig, error) {
	username := opts.Username
	if username == "" {
		username = "admin"
	}
	if err := ValidateApplianceUsername(username); err != nil {
		return nil, err
	}
	if opts.KeyPath != "" {
		if _, err := ValidateCredentialFilePath(opts.KeyPath, "SSH identity key"); err != nil {
			return nil, err
		}
	}

	var authMethods []ssh.AuthMethod

	// 1. Password authentication if provided
	pw := opts.Password
	if len(opts.PasswordBytes) > 0 {
		if err := ValidateAppliancePassword(string(opts.PasswordBytes)); err != nil {
			return nil, err
		}
		if pw == "" {
			pw = string(opts.PasswordBytes)
		}
	}
	if pw != "" {
		if err := ValidateAppliancePassword(pw); err != nil {
			return nil, err
		}
		authMethods = append(authMethods, ssh.Password(pw))
		// Also support keyboard-interactive (PAM / TACACS+ / RADIUS)
		authMethods = append(authMethods, ssh.KeyboardInteractive(
			func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pw
				}
				return answers, nil
			},
		))
	}

	// 2. Explicit private key if provided
	if opts.KeyPath != "" {
		keyBytes, err := os.ReadFile(opts.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read private key at %s: %w", opts.KeyPath, err)
		}
		var signer ssh.Signer
		var passBytes []byte
		if len(opts.PassphraseBytes) > 0 {
			passBytes = make([]byte, len(opts.PassphraseBytes))
			copy(passBytes, opts.PassphraseBytes)
		} else if opts.Passphrase != "" {
			passBytes = []byte(opts.Passphrase)
		}

		if len(passBytes) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, passBytes)
			auth.ZeroBytes(passBytes)
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		// Zero private key file buffer immediately from memory after parsing
		auth.ZeroBytes(keyBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}

	// 3. Fallback to default SSH keys / agent only if no explicit password or key was given
	if pw == "" && opts.KeyPath == "" {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if agentConn, err := net.Dial("unix", sock); err == nil {
				ag := agent.NewClient(agentConn)
				if signers, err := ag.Signers(); err == nil && len(signers) > 0 {
					authMethods = append(authMethods, ssh.PublicKeysCallback(ag.Signers))
				}
			}
		}

		home, err := os.UserHomeDir()
		if err == nil {
			commonKeys := []string{
				filepath.Join(home, ".ssh", "id_ed25519"),
				filepath.Join(home, ".ssh", "id_rsa"),
				filepath.Join(home, ".ssh", "id_ecdsa"),
			}
			var signers []ssh.Signer
			for _, kpath := range commonKeys {
				if keyBytes, err := os.ReadFile(kpath); err == nil {
					signer, parseErr := ssh.ParsePrivateKey(keyBytes)
					// Zero unencrypted private key bytes immediately from memory
					auth.ZeroBytes(keyBytes)
					if parseErr == nil {
						signers = append(signers, signer)
					}
				}
			}
			if len(signers) > 0 {
				authMethods = append(authMethods, ssh.PublicKeys(signers...))
			}
		}
	}

	if len(authMethods) == 0 {
		return nil, fmt.Errorf("no SSH authentication methods available (provide password, key, or active SSH agent)")
	}

	hostKeyCb, err := resolveHostKeyCallback(opts)
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSCPTimeout
	}

	config := &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCb,
		Timeout:         timeout,
	}

	return config, nil
}

func targetRemoteAddr(hostname string, fallback net.Addr) net.Addr {
	h, pStr, err := net.SplitHostPort(hostname)
	if err != nil {
		return fallback
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	port, pErr := strconv.Atoi(pStr)
	if ip != nil && pErr == nil && port > 0 {
		return &net.TCPAddr{IP: ip, Port: port}
	}
	return fallback
}

func isLoopbackSSHHost(hostname string) bool {
	h := hostname
	if splitH, _, err := net.SplitHostPort(hostname); err == nil {
		h = splitH
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// resolveHostKeyCallback configures SSH host-key verification:
//   - If opts.HostKeyCallback is explicitly supplied, it is used directly.
//   - If opts.InsecureIgnoreHostKey or MYF5_INSECURE_IGNORE_HOST_KEY=1 is set, host-key checks are bypassed.
//   - If opts.KnownHostsPath or MYF5_SSH_KNOWN_HOSTS is set (or MYF5_STRICT_HOST_KEY_CHECKING=1),
//     strict OpenSSH known_hosts verification is enforced (unknown and mismatched keys are rejected).
//   - Otherwise, for non-loopback hosts when ~/.ssh/known_hosts exists, recorded host-key mismatches
//     (e.g. cloud EIP reassignment or MITM) are rejected before credentials are sent, while unrecorded
//     lab hosts remain accepted for backward compatibility.
func resolveHostKeyCallback(opts SCPOptions) (ssh.HostKeyCallback, error) {
	if opts.HostKeyCallback != nil {
		return opts.HostKeyCallback, nil
	}
	if opts.InsecureIgnoreHostKey || isTruthyEnv("MYF5_INSECURE_IGNORE_HOST_KEY") {
		return ssh.InsecureIgnoreHostKey(), nil // #nosec G106 -- explicit caller/env opt-in for ephemeral labs
	}

	khPath := strings.TrimSpace(opts.KnownHostsPath)
	if khPath == "" {
		khPath = strings.TrimSpace(os.Getenv("MYF5_SSH_KNOWN_HOSTS"))
	}
	strict := khPath != "" || isTruthyEnv("MYF5_STRICT_HOST_KEY_CHECKING")

	if khPath == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidate := filepath.Join(home, ".ssh", "known_hosts")
			if fi, statErr := os.Stat(candidate); statErr == nil && fi.Mode().IsRegular() {
				khPath = candidate
			}
		}
	}

	if strict {
		if khPath == "" {
			return nil, fmt.Errorf("strict SSH host-key checking enabled (MYF5_STRICT_HOST_KEY_CHECKING), but no known_hosts file was found (set --known-hosts or MYF5_SSH_KNOWN_HOSTS)")
		}
		for _, r := range khPath {
			if r < 32 || r == 127 {
				return nil, fmt.Errorf("SSH known_hosts path cannot contain control characters")
			}
		}
		cleanKH := filepath.Clean(khPath)
		fi, err := os.Stat(cleanKH)
		if err != nil {
			return nil, fmt.Errorf("failed to access SSH known_hosts file %s: %w", cleanKH, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("SSH known_hosts path must be a regular file: %s", cleanKH)
		}
		cb, err := knownhosts.New(cleanKH)
		if err != nil {
			return nil, fmt.Errorf("failed to parse SSH known_hosts file %s: %w", cleanKH, err)
		}
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if err := cb(hostname, targetRemoteAddr(hostname, remote), key); err != nil {
				return fmt.Errorf("SSH host-key verification failed against %s: %w", cleanKH, err)
			}
			return nil
		}, nil
	}

	if khPath != "" {
		if cb, err := knownhosts.New(khPath); err == nil {
			return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
				if isLoopbackSSHHost(hostname) {
					return nil
				}
				if khErr := cb(hostname, targetRemoteAddr(hostname, remote), key); khErr != nil {
					var keyErr *knownhosts.KeyError
					if errors.As(khErr, &keyErr) && len(keyErr.Want) > 0 {
						return fmt.Errorf("SSH host-key mismatch for %s against %s (possible IP reassignment or MITM): %w", hostname, khPath, khErr)
					}
					var revErr *knownhosts.RevokedError
					if errors.As(khErr, &revErr) {
						return fmt.Errorf("SSH host key for %s is revoked in %s: %w", hostname, khPath, khErr)
					}
				}
				return nil
			}, nil
		}
	}

	return ssh.InsecureIgnoreHostKey(), nil // #nosec G106 -- fallback when host is not recorded in known_hosts and strict mode is unset
}

// SCPUpload streams a local file to a remote appliance using the standard SCP sink protocol over SSH.
// It reports transfer progress via progressCb.
// destDir defaults to /shared/images for ISO/hotfix files, and /var/tmp for other files.
func SCPUpload(ctx context.Context, localPath string, destDir string, opts SCPOptions, progressCb func(transferred, total int64)) (string, error) {
	file, err := os.Open(localPath)
	if err != nil {
		return "", fmt.Errorf("failed to open local file: %w", err)
	}
	defer file.Close()

	stat, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("failed to stat local file: %w", err)
	}
	fileSize := stat.Size()
	baseFilename := filepath.Base(localPath)
	filePerm := stat.Mode().Perm()
	if filePerm == 0 || runtime.GOOS == "windows" {
		filePerm = 0644
	}

	// Default destination directories for TMOS / BIG-IQ
	if destDir == "" {
		lowerName := strings.ToLower(baseFilename)
		if strings.HasSuffix(lowerName, ".iso") || strings.HasSuffix(lowerName, ".iso.zip") || strings.Contains(lowerName, "hotfix") {
			destDir = "/shared/images"
		} else {
			destDir = "/var/tmp"
		}
	} else if path.Base(destDir) == baseFilename || path.Ext(destDir) != "" {
		baseFilename = path.Base(destDir)
		destDir = path.Dir(destDir)
	}
	if err := ValidateRemoteAppliancePath(destDir); err != nil {
		return "", fmt.Errorf("invalid destination directory: %w", err)
	}
	if err := ValidateRemoteAppliancePath(path.Join(destDir, baseFilename)); err != nil {
		return "", fmt.Errorf("invalid destination file path: %w", err)
	}

	host, port := CleanSSHHost(opts.Host)
	if opts.Port > 0 {
		port = opts.Port
	}
	opts.Host = host
	opts.Port = port

	clientConfig, err := BuildSSHClientConfig(opts)
	if err != nil {
		return "", err
	}

	// Dial with context cancellation and proxy support
	dialTimeout := opts.Timeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultSCPTimeout
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	defer dialCancel()

	addr := net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port))
	netConn, err := client.DialProxy(dialCtx, "tcp", addr, nil)
	if err != nil {
		return "", fmt.Errorf("failed connecting to SSH on %s: %w", addr, err)
	}
	defer netConn.Close()

	conn, chans, reqs, err := ssh.NewClientConn(netConn, addr, clientConfig)
	if err != nil {
		return "", fmt.Errorf("SSH handshake failed with %s: %w", addr, err)
	}
	sshClient := ssh.NewClient(conn, chans, reqs)
	defer sshClient.Close()

	session, err := sshClient.NewSession()
	if err != nil {
		return "", fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("failed to create stdin pipe: %w", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("failed to create stdout pipe: %w", err)
	}

	uploadDone := make(chan struct{})
	defer close(uploadDone)
	go func() {
		select {
		case <-uploadDone:
		case <-ctx.Done():
			_ = session.Close()
			_ = sshClient.Close()
		}
	}()

	scpCmd := fmt.Sprintf("scp -t %s", destDir)
	if err := session.Start(scpCmd); err != nil {
		return "", fmt.Errorf("failed to start scp sink on remote appliance: %w", err)
	}

	rd := bufio.NewReader(stdout)

	// Step 1: Wait for initial ready acknowledgement from remote scp
	if err := checkAck(rd); err != nil {
		return "", fmt.Errorf("initial scp handshake failed: %w", err)
	}

	// Step 2: Send file header: C<mode> <length> <filename>\n
	header := fmt.Sprintf("C%04o %d %s\n", filePerm, fileSize, baseFilename)
	if _, err := io.WriteString(stdin, header); err != nil {
		return "", fmt.Errorf("failed to send scp header: %w", err)
	}

	// Step 3: Wait for header acknowledgement
	if err := checkAck(rd); err != nil {
		return "", fmt.Errorf("scp header rejected: %w", err)
	}

	// Step 4: Stream file content with progress reporting
	buf := make([]byte, 64*1024)
	var transferred int64 = 0

	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		default:
		}

		n, rErr := file.Read(buf)
		if n > 0 {
			if _, wErr := stdin.Write(buf[:n]); wErr != nil {
				return "", fmt.Errorf("failed writing to scp session: %w", wErr)
			}
			transferred += int64(n)
			if progressCb != nil {
				progressCb(transferred, fileSize)
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			return "", fmt.Errorf("failed reading local file: %w", rErr)
		}
	}

	// Step 5: Send EOF null byte
	if _, err := stdin.Write([]byte{0}); err != nil {
		return "", fmt.Errorf("failed sending scp EOF byte: %w", err)
	}

	// Step 6: Wait for transfer completion acknowledgement
	if err := checkAck(rd); err != nil {
		return "", fmt.Errorf("scp completion rejected: %w", err)
	}

	_ = stdin.Close()
	if err := session.Wait(); err != nil {
		var exitMissing *ssh.ExitMissingError
		if !errors.As(err, &exitMissing) {
			return "", fmt.Errorf("scp session completed with error: %w", err)
		}
	}

	destPath := path.Join(destDir, baseFilename)
	return destPath, nil
}

// SCPDownload downloads a remote file from a BIG-IP or BIG-IQ appliance to localDest
// using the native Go SCP source protocol (scp -f) over SSH.
// Progress updates are reported via progressCb if non-nil.
func SCPDownload(ctx context.Context, remotePath, localDest string, opts SCPOptions, progressCb func(transferred, total int64)) (string, error) {
	if remotePath == "" {
		return "", fmt.Errorf("remote path cannot be empty")
	}
	if err := ValidateApplianceDownloadPath(remotePath); err != nil {
		return "", fmt.Errorf("invalid remote path: %w", err)
	}
	cleanRemote := path.Clean(remotePath)
	baseFilename := path.Base(cleanRemote)
	if baseFilename == "" || baseFilename == "." || baseFilename == "/" {
		return "", fmt.Errorf("invalid remote file path: %q", remotePath)
	}

	cleanLocal := filepath.Clean(localDest)
	fi, err := os.Stat(cleanLocal)
	if err == nil && fi.IsDir() {
		cleanLocal = filepath.Join(cleanLocal, baseFilename)
	} else if strings.HasSuffix(localDest, string(filepath.Separator)) || strings.HasSuffix(localDest, "/") {
		cleanLocal = filepath.Join(cleanLocal, baseFilename)
	}
	if dir := filepath.Dir(cleanLocal); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return "", fmt.Errorf("failed to create destination directory: %w", err)
		}
	}

	host, port := CleanSSHHost(opts.Host)
	if opts.Port > 0 {
		port = opts.Port
	}
	opts.Host = host
	opts.Port = port

	clientConfig, err := BuildSSHClientConfig(opts)
	if err != nil {
		return "", err
	}

	addr := net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port))

	dialTimeout := opts.Timeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultSCPTimeout
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	defer dialCancel()

	conn, err := client.DialProxy(dialCtx, "tcp", addr, nil)
	if err != nil {
		return "", fmt.Errorf("SSH connection to %s failed: %w", addr, err)
	}
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientConfig)
	if err != nil {
		return "", fmt.Errorf("SSH handshake failed with %s: %w", addr, err)
	}
	sshClient := ssh.NewClient(sshConn, chans, reqs)
	defer sshClient.Close()

	session, err := sshClient.NewSession()
	if err != nil {
		return "", fmt.Errorf("failed to open SSH session: %w", err)
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("failed to open session stdin: %w", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("failed to open session stdout: %w", err)
	}

	downloadDone := make(chan struct{})
	defer close(downloadDone)
	go func() {
		select {
		case <-downloadDone:
		case <-ctx.Done():
			_ = session.Close()
			_ = sshClient.Close()
		}
	}()

	cmd := fmt.Sprintf("scp -f %s", cleanRemote)
	if err := session.Start(cmd); err != nil {
		return "", fmt.Errorf("failed to start scp on remote appliance: %w", err)
	}

	// Step 1: Send initial null byte to tell server ready to receive
	if _, err := stdin.Write([]byte{0}); err != nil {
		return "", fmt.Errorf("failed to initiate scp handshake: %w", err)
	}

	rd := bufio.NewReader(stdout)

	// Step 2: Read control header line from server
	headerLine, err := rd.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("failed reading scp header: %w", err)
	}
	headerLine = strings.TrimRight(headerLine, "\r\n")

	// Check if server sent an error (starts with \x01 or \x02)
	if len(headerLine) > 0 && (headerLine[0] == 1 || headerLine[0] == 2) {
		return "", fmt.Errorf("remote scp error: %s", headerLine[1:])
	}

	if !strings.HasPrefix(headerLine, "C") {
		return "", fmt.Errorf("unexpected scp response: %q", headerLine)
	}

	parts := strings.SplitN(headerLine, " ", 3)
	if len(parts) < 3 {
		return "", fmt.Errorf("malformed scp file header: %q", headerLine)
	}

	fileSize, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || fileSize < 0 {
		return "", fmt.Errorf("invalid file size in scp header: %q", parts[1])
	}

	// Step 3: Send acknowledgement to begin file transfer
	if _, err := stdin.Write([]byte{0}); err != nil {
		return "", fmt.Errorf("failed sending scp ready ack: %w", err)
	}

	partFile := cleanLocal + ".part"
	outFile, err := os.OpenFile(partFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return "", fmt.Errorf("failed creating local file %s: %w", partFile, err)
	}
	var transferSuccess bool
	defer func() {
		_ = outFile.Close()
		if !transferSuccess {
			_ = os.Remove(partFile)
		}
	}()

	buf := make([]byte, 64*1024)
	var transferred int64
	var writeErr error

	for transferred < fileSize {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}

		toRead := int64(len(buf))
		if remaining := fileSize - transferred; remaining < toRead {
			toRead = remaining
		}

		n, rErr := rd.Read(buf[:toRead])
		if n > 0 {
			if _, wErr := outFile.Write(buf[:n]); wErr != nil {
				writeErr = wErr
				break
			}
			transferred += int64(n)
			if progressCb != nil {
				progressCb(transferred, fileSize)
			}
		}
		if rErr != nil {
			if rErr == io.EOF && transferred == fileSize {
				break
			}
			writeErr = fmt.Errorf("failed reading scp payload: %w", rErr)
			break
		}
	}

	if writeErr != nil {
		return "", writeErr
	}

	// Step 4: Verify server EOF acknowledgement byte (\x00)
	ackByte, err := rd.ReadByte()
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("failed reading scp completion byte: %w", err)
	}
	if ackByte != 0 && err == nil {
		return "", fmt.Errorf("server sent unexpected scp completion status: %d", ackByte)
	}

	// Step 5: Send final client acknowledgement
	_, _ = stdin.Write([]byte{0})
	_ = stdin.Close()

	if err := session.Wait(); err != nil {
		var exitMissing *ssh.ExitMissingError
		if !errors.As(err, &exitMissing) {
			return "", fmt.Errorf("scp session completed with error: %w", err)
		}
	}

	if err := outFile.Close(); err != nil {
		return "", fmt.Errorf("failed closing downloaded file: %w", err)
	}

	if err := os.Rename(partFile, cleanLocal); err != nil {
		return "", fmt.Errorf("failed finalizing downloaded file: %w", err)
	}
	transferSuccess = true

	return cleanLocal, nil
}

// checkAck reads an acknowledgement byte from the SCP sink stream.
// Byte 0 indicates success. Bytes 1 and 2 indicate warnings or fatal errors with a message string.
func checkAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	if b == 0 {
		return nil
	}
	message, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("scp error code %d", b)
	}
	return fmt.Errorf("scp error code %d: %s", b, strings.TrimSpace(message))
}

// GenerateQKViewSSH triggers /usr/bin/qkview over SSH to generate a diagnostic bundle on the appliance.
func GenerateQKViewSSH(ctx context.Context, opts SCPOptions, requestedFilename string, complete bool, statusCb func(status string)) (string, error) {
	filename := requestedFilename
	if filename == "" {
		cleanHost := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '_'
		}, opts.Host)
		filename = fmt.Sprintf("qkview_%s_%s.qkview", cleanHost, time.Now().UTC().Format("20060102T150405Z"))
	}
	if !strings.HasSuffix(filename, ".qkview") {
		filename += ".qkview"
	}
	if err := ValidateQKViewFilename(filename); err != nil {
		return "", err
	}

	clientConfig, err := BuildSSHClientConfig(opts)
	if err != nil {
		return "", fmt.Errorf("failed to configure SSH client: %w", err)
	}

	host, port := CleanSSHHost(opts.Host)
	if opts.Port > 0 {
		port = opts.Port
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSCPTimeout
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, timeout)
	defer dialCancel()

	conn, err := client.DialProxy(dialCtx, "tcp", addr, nil)
	if err != nil {
		return "", fmt.Errorf("SSH connection to %s failed: %w", addr, err)
	}
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientConfig)
	if err != nil {
		return "", fmt.Errorf("SSH handshake failed: %w", err)
	}
	defer sshConn.Close()

	sshClient := ssh.NewClient(sshConn, chans, reqs)
	defer sshClient.Close()

	remotePath := "/var/tmp/qkviews/" + filename
	args := "-f " + remotePath
	if complete {
		args = "-s0 " + args
	}
	cmd := fmt.Sprintf("mkdir -p /var/tmp/qkviews && /usr/bin/qkview %s", args)

	if statusCb != nil {
		statusCb("Executing /usr/bin/qkview over SSH")
	}

	runSession := func(commandStr string) (string, error) {
		session, sErr := sshClient.NewSession()
		if sErr != nil {
			return "", fmt.Errorf("failed to create SSH session: %w", sErr)
		}
		defer session.Close()

		var stderr bytes.Buffer
		session.Stderr = &stderr

		done := make(chan error, 1)
		go func() {
			done <- session.Run(commandStr)
		}()

		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()

		stages := []string{
			"Gathering MCP system configuration",
			"Collecting TMOS network interfaces & routing tables",
			"Compressing diagnostic logs & audit records",
			"Compiling system hardware metrics & health states",
			"Packaging diagnostics into archive",
		}
		stageIdx := 0

		for {
			select {
			case <-ctx.Done():
				_ = session.Signal(ssh.SIGINT)
				return stderr.String(), ctx.Err()
			case rErr := <-done:
				return stderr.String(), rErr
			case <-ticker.C:
				if statusCb != nil {
					statusCb(stages[stageIdx%len(stages)])
					stageIdx++
				}
			}
		}
	}

	errStr, runErr := runSession(cmd)
	if runErr != nil && ctx.Err() == nil {
		// If the user's login shell is tmsh (e.g. default for admin on BIG-IP VE), running bash commands directly
		// returns 'Syntax Error: unexpected argument'. Fall back to 'run util bash -c ...'.
		if strings.Contains(errStr, "Syntax Error:") || strings.Contains(errStr, "unexpected argument") {
			tmshCmd := fmt.Sprintf("run util bash -c %q", cmd)
			errStr, runErr = runSession(tmshCmd)
		}
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("QKView generation failed over SSH: %w (stderr: %s)", runErr, strings.TrimSpace(errStr))
	}
	return filename, nil
}

// DeleteQKViewSSH removes the temporary QKView file from the appliance over SSH.
func DeleteQKViewSSH(ctx context.Context, opts SCPOptions, filename string) error {
	if err := ValidateQKViewFilename(filename); err != nil {
		return err
	}

	clientConfig, err := BuildSSHClientConfig(opts)
	if err != nil {
		return fmt.Errorf("failed to configure SSH client: %w", err)
	}

	host, port := CleanSSHHost(opts.Host)
	if opts.Port > 0 {
		port = opts.Port
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSCPTimeout
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, timeout)
	defer dialCancel()

	conn, err := client.DialProxy(dialCtx, "tcp", addr, nil)
	if err != nil {
		return fmt.Errorf("SSH connection failed: %w", err)
	}
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientConfig)
	if err != nil {
		return fmt.Errorf("SSH handshake failed: %w", err)
	}
	defer sshConn.Close()

	sshClient := ssh.NewClient(sshConn, chans, reqs)
	defer sshClient.Close()

	remotePath := "/var/tmp/qkviews/" + filename
	cmd := fmt.Sprintf("rm -f %s", remotePath)

	runDeleteSession := func(commandStr string) (string, error) {
		session, sErr := sshClient.NewSession()
		if sErr != nil {
			return "", fmt.Errorf("failed to create SSH session: %w", sErr)
		}
		defer session.Close()

		var stderr bytes.Buffer
		session.Stderr = &stderr

		runDone := make(chan error, 1)
		go func() {
			runDone <- session.Run(commandStr)
		}()
		select {
		case <-ctx.Done():
			_ = session.Close()
			return stderr.String(), ctx.Err()
		case rErr := <-runDone:
			return stderr.String(), rErr
		}
	}

	errStr, runErr := runDeleteSession(cmd)
	if runErr != nil && ctx.Err() == nil {
		// Fall back to 'run util bash -c ...' when the appliance user's default login shell is tmsh.
		if strings.Contains(errStr, "Syntax Error:") || strings.Contains(errStr, "unexpected argument") {
			tmshCmd := fmt.Sprintf("run util bash -c %q", cmd)
			_, runErr = runDeleteSession(tmshCmd)
		}
	}
	return runErr
}
