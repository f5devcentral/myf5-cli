package f5os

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
	"myf5-cli/pkg/bigip"
	"myf5-cli/pkg/client"
)

// DefaultSCPTimeout is the default dial timeout for F5OS SSH/SCP operations.
const DefaultSCPTimeout = 30 * time.Second

// SCPOptions configures SSH/SCP authentication and strict host-key verification for F5OS appliances.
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
	InsecureIgnoreHostKey bool // Explicit opt-in only; strict known_hosts is enforced by default
	HostKeyCallback       ssh.HostKeyCallback
	Timeout               time.Duration
}

// Zero securely scrubs password and passphrase buffers from memory.
func (o *SCPOptions) Zero() {
	if o == nil {
		return
	}
	if len(o.PasswordBytes) > 0 {
		auth.ZeroBytes(o.PasswordBytes)
		o.PasswordBytes = nil
	}
	if len(o.PassphraseBytes) > 0 {
		auth.ZeroBytes(o.PassphraseBytes)
		o.PassphraseBytes = nil
	}
	o.Password = ""
	o.Passphrase = ""
}

// String implements fmt.Stringer with strict secret redaction.
func (o SCPOptions) String() string {
	pw := "[EMPTY]"
	if o.Password != "" || len(o.PasswordBytes) > 0 {
		pw = "[REDACTED]"
	}
	pp := "[EMPTY]"
	if o.Passphrase != "" || len(o.PassphraseBytes) > 0 {
		pp = "[REDACTED]"
	}
	return fmt.Sprintf("f5os.SCPOptions{Host: %q, Port: %d, Username: %q, Password: %s, KeyPath: %q, Passphrase: %s}",
		o.Host, o.Port, o.Username, pw, o.KeyPath, pp)
}

// GoString implements fmt.GoStringer with strict secret redaction.
func (o SCPOptions) GoString() string {
	return o.String()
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

// resolveStrictHostKeyCallback enforces strict OpenSSH known_hosts verification by default.
// Host-key verification is ONLY bypassed when InsecureIgnoreHostKey or MYF5_INSECURE_IGNORE_HOST_KEY=1 is explicitly set.
func resolveStrictHostKeyCallback(opts SCPOptions) (ssh.HostKeyCallback, error) {
	if opts.HostKeyCallback != nil {
		return opts.HostKeyCallback, nil
	}
	if opts.InsecureIgnoreHostKey || isTruthyEnv("MYF5_INSECURE_IGNORE_HOST_KEY") {
		return ssh.InsecureIgnoreHostKey(), nil // #nosec G106 -- explicit caller/env opt-in for ephemeral labs
	}

	khPath := strings.TrimSpace(opts.KnownHostsPath)
	if khPath == "" {
		khPath = strings.TrimSpace(os.Getenv("F5OS_KNOWN_HOSTS"))
	}
	if khPath == "" {
		khPath = strings.TrimSpace(os.Getenv("MYF5_SSH_KNOWN_HOSTS"))
	}
	if khPath == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidate := filepath.Join(home, ".ssh", "known_hosts")
			if fi, statErr := os.Stat(candidate); statErr == nil && fi.Mode().IsRegular() {
				khPath = candidate
			}
		}
	}

	if khPath == "" {
		return nil, errors.New("strict SSH host-key verification requires a known_hosts file (set --known-hosts, F5OS_KNOWN_HOSTS, MYF5_SSH_KNOWN_HOSTS, or populate ~/.ssh/known_hosts; pass --insecure only for ephemeral labs)")
	}

	cleanKH, err := bigip.ValidateCredentialFilePath(khPath, "SSH known_hosts")
	if err != nil {
		return nil, err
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

// BuildSSHClientConfig builds an *ssh.ClientConfig for F5OS with strict host-key checking by default.
func BuildSSHClientConfig(opts SCPOptions) (*ssh.ClientConfig, error) {
	username := strings.TrimSpace(opts.Username)
	if username == "" {
		username = "admin"
	}
	if err := bigip.ValidateApplianceUsername(username); err != nil {
		return nil, err
	}
	if opts.KeyPath != "" {
		if _, err := bigip.ValidateCredentialFilePath(opts.KeyPath, "SSH identity key"); err != nil {
			return nil, err
		}
	}

	var authMethods []ssh.AuthMethod

	pw := opts.Password
	if len(opts.PasswordBytes) > 0 {
		if err := bigip.ValidateAppliancePassword(string(opts.PasswordBytes)); err != nil {
			return nil, err
		}
		if pw == "" {
			pw = string(opts.PasswordBytes)
		}
	}
	if pw != "" {
		if err := bigip.ValidateAppliancePassword(pw); err != nil {
			return nil, err
		}
		authMethods = append(authMethods, ssh.Password(pw))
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
		auth.ZeroBytes(keyBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse SSH private key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}

	if pw == "" && opts.KeyPath == "" {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if agentConn, err := net.Dial("unix", sock); err == nil {
				ag := agent.NewClient(agentConn)
				if signers, err := ag.Signers(); err == nil && len(signers) > 0 {
					authMethods = append(authMethods, ssh.PublicKeysCallback(ag.Signers))
				}
			}
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			var signers []ssh.Signer
			for _, kpath := range []string{
				filepath.Join(home, ".ssh", "id_ed25519"),
				filepath.Join(home, ".ssh", "id_rsa"),
				filepath.Join(home, ".ssh", "id_ecdsa"),
			} {
				if keyBytes, err := os.ReadFile(kpath); err == nil {
					signer, parseErr := ssh.ParsePrivateKey(keyBytes)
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
		return nil, errors.New("no SSH authentication methods available (provide password, -i key, or active SSH agent)")
	}

	hostKeyCb, err := resolveStrictHostKeyCallback(opts)
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSCPTimeout
	}

	return &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCb,
		Timeout:         timeout,
	}, nil
}

func dialF5OSSSH(ctx context.Context, opts SCPOptions) (*ssh.Client, string, error) {
	host, port := bigip.CleanSSHHost(opts.Host)
	if opts.Port > 0 {
		port = opts.Port
	}
	if port <= 0 {
		port = DefaultSSHPort
	}
	opts.Host = host
	opts.Port = port

	clientCfg, err := BuildSSHClientConfig(opts)
	if err != nil {
		return nil, "", err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSCPTimeout
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, timeout)
	defer dialCancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	rawConn, err := client.DialProxy(dialCtx, "tcp", addr, nil)
	if err != nil {
		return nil, "", fmt.Errorf("SSH connection to %s failed: %w", addr, err)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, clientCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, "", fmt.Errorf("SSH handshake with %s failed: %w", addr, err)
	}
	return ssh.NewClient(sshConn, chans, reqs), host, nil
}

func checkSCPAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	if b == 0 {
		return nil
	}
	msg, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("scp error code %d", b)
	}
	return fmt.Errorf("scp error code %d: %s", b, strings.TrimSpace(msg))
}

// SCPUpload streams a local file to an F5OS appliance via the legacy SCP sink protocol (scp -t).
// When targeting a VELOS Partition image directory (images / images/ / IMAGES / default),
// the remote destination is mapped to UPPERCASE "IMAGES" as required by live F5OS-C 1.8.2.
func SCPUpload(ctx context.Context, localPath, destDir, role string, opts SCPOptions, progressCb func(transferred, total int64)) (string, error) {
	f, err := os.Open(localPath)
	if err != nil {
		return "", fmt.Errorf("failed to open local file: %w", err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("failed to stat local file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("local path %s is not a regular file", localPath)
	}
	fileSize := st.Size()
	baseFilename := filepath.Base(localPath)
	if err := validateVirtualPath(baseFilename); err != nil {
		return "", err
	}
	filePerm := st.Mode().Perm()
	if filePerm == 0 || runtime.GOOS == "windows" {
		filePerm = 0644
	}

	mappedDest := MapSCPUploadDest(destDir, role)
	if err := validateVirtualPath(mappedDest); err != nil {
		return "", err
	}

	sshClient, _, err := dialF5OSSSH(ctx, opts)
	if err != nil {
		return "", err
	}
	defer sshClient.Close()

	session, err := sshClient.NewSession()
	if err != nil {
		return "", fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("failed to open stdin pipe: %w", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("failed to open stdout pipe: %w", err)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-ctx.Done():
			_ = session.Close()
			_ = sshClient.Close()
		}
	}()

	if err := session.Start(fmt.Sprintf("scp -t %s", mappedDest)); err != nil {
		return "", fmt.Errorf("failed to start legacy scp sink on F5OS: %w", err)
	}

	rd := bufio.NewReader(stdout)
	if err := checkSCPAck(rd); err != nil {
		return "", fmt.Errorf("initial scp handshake failed: %w", err)
	}

	header := fmt.Sprintf("C%04o %d %s\n", filePerm, fileSize, baseFilename)
	if _, err := io.WriteString(stdin, header); err != nil {
		return "", fmt.Errorf("failed to send scp header: %w", err)
	}
	if err := checkSCPAck(rd); err != nil {
		return "", fmt.Errorf("scp header rejected: %w", err)
	}

	buf := make([]byte, 64*1024)
	var transferred int64
	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		n, rErr := f.Read(buf)
		if n > 0 {
			if _, wErr := stdin.Write(buf[:n]); wErr != nil {
				return "", fmt.Errorf("failed writing scp stream: %w", wErr)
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

	if _, err := stdin.Write([]byte{0}); err != nil {
		return "", fmt.Errorf("failed sending scp EOF byte: %w", err)
	}
	if err := checkSCPAck(rd); err != nil {
		return "", fmt.Errorf("scp transfer completion rejected: %w", err)
	}

	_ = stdin.Close()
	if err := session.Wait(); err != nil {
		var exitMissing *ssh.ExitMissingError
		if !errors.As(err, &exitMissing) {
			return "", fmt.Errorf("scp upload session exited with error: %w", err)
		}
	}

	return path.Join(mappedDest, baseFilename), nil
}

// SCPDownload streams a remote F5OS file to localDest using legacy SCP source protocol (scp -f).
// QKViews are mapped to lowercase "diags/shared/qkview/<barename>" and written with mode 0600 atomically.
func SCPDownload(ctx context.Context, remotePath, localDest string, opts SCPOptions, progressCb func(transferred, total int64)) (string, error) {
	mappedRemote, err := MapSCPDownloadPath(remotePath)
	if err != nil {
		return "", err
	}
	baseFilename := path.Base(mappedRemote)
	if baseFilename == "" || baseFilename == "." || baseFilename == "/" {
		return "", fmt.Errorf("invalid remote file path %q", remotePath)
	}

	cleanLocal := filepath.Clean(localDest)
	if fi, statErr := os.Stat(cleanLocal); statErr == nil && fi.IsDir() {
		cleanLocal = filepath.Join(cleanLocal, baseFilename)
	} else if strings.HasSuffix(localDest, string(filepath.Separator)) || strings.HasSuffix(localDest, "/") {
		cleanLocal = filepath.Join(cleanLocal, baseFilename)
	}
	destDir := filepath.Dir(cleanLocal)
	if destDir != "." && destDir != "" {
		if err := os.MkdirAll(destDir, 0750); err != nil {
			return "", fmt.Errorf("failed to create destination directory: %w", err)
		}
	}

	sshClient, _, err := dialF5OSSSH(ctx, opts)
	if err != nil {
		return "", err
	}
	defer sshClient.Close()

	session, err := sshClient.NewSession()
	if err != nil {
		return "", fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("failed to open stdin pipe: %w", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("failed to open stdout pipe: %w", err)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-ctx.Done():
			_ = session.Close()
			_ = sshClient.Close()
		}
	}()

	if err := session.Start(fmt.Sprintf("scp -f %s", mappedRemote)); err != nil {
		return "", fmt.Errorf("failed to start legacy scp source on F5OS: %w", err)
	}

	if _, err := stdin.Write([]byte{0}); err != nil {
		return "", fmt.Errorf("failed initiating scp handshake: %w", err)
	}

	rd := bufio.NewReader(stdout)
	headerLine, err := rd.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("failed reading scp header: %w", err)
	}
	headerLine = strings.TrimRight(headerLine, "\r\n")
	if len(headerLine) > 0 && (headerLine[0] == 1 || headerLine[0] == 2) {
		return "", fmt.Errorf("remote scp error: %s", strings.TrimSpace(headerLine[1:]))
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

	if _, err := stdin.Write([]byte{0}); err != nil {
		return "", fmt.Errorf("failed sending scp ready ack: %w", err)
	}

	tmpDir := destDir
	if tmpDir == "" {
		tmpDir = "."
	}
	tmpFile, err := os.CreateTemp(tmpDir, ".myf5-f5os-scp-*.part")
	if err != nil {
		return "", fmt.Errorf("failed creating temporary download file: %w", err)
	}
	tmpPath := tmpFile.Name()
	success := false
	defer func() {
		_ = tmpFile.Close()
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmpFile.Chmod(0600); err != nil {
			return "", fmt.Errorf("failed setting 0600 permissions on download file: %w", err)
		}
	}

	buf := make([]byte, 64*1024)
	var transferred int64
	for transferred < fileSize {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		toRead := int64(len(buf))
		if rem := fileSize - transferred; rem < toRead {
			toRead = rem
		}
		n, rErr := rd.Read(buf[:toRead])
		if n > 0 {
			if _, wErr := tmpFile.Write(buf[:n]); wErr != nil {
				return "", fmt.Errorf("failed writing downloaded file: %w", wErr)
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
			return "", fmt.Errorf("failed reading scp payload: %w", rErr)
		}
	}

	ackByte, err := rd.ReadByte()
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("failed reading scp completion byte: %w", err)
	}
	if err == nil && ackByte != 0 {
		return "", fmt.Errorf("server returned unexpected scp completion byte: %d", ackByte)
	}

	_, _ = stdin.Write([]byte{0})
	_ = stdin.Close()

	if err := session.Wait(); err != nil {
		var exitMissing *ssh.ExitMissingError
		if !errors.As(err, &exitMissing) {
			return "", fmt.Errorf("scp download session exited with error: %w", err)
		}
	}

	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("failed closing downloaded file: %w", err)
	}
	if err := os.Rename(tmpPath, cleanLocal); err != nil {
		return "", fmt.Errorf("failed finalizing downloaded file: %w", err)
	}
	success = true
	return cleanLocal, nil
}

// GetSystemInfoSSH connects to F5OS ConfD CLI via piped SSH shell (equivalent to `ssh -T admin@host`,
// because F5OS restricts `admin` SSH to ConfD CLI and rejects arbitrary exec commands) and parses
// `show system version`, `show system state`, and `show components` output.
func GetSystemInfoSSH(ctx context.Context, opts SCPOptions) (*SystemInfo, error) {
	sshClient, host, err := dialF5OSSSH(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer sshClient.Close()

	session, err := sshClient.NewSession()
	if err != nil {
		return nil, fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer session.Close()

	var stdout, stderr bytes.Buffer
	session.Stdin = strings.NewReader("show system version | nomore\nshow system state | nomore\nshow components | nomore\nexit\n")
	session.Stdout = &stdout
	session.Stderr = &stderr

	done := make(chan error, 1)
	go func() {
		if startErr := session.Shell(); startErr != nil {
			done <- startErr
			return
		}
		done <- session.Wait()
	}()

	select {
	case <-ctx.Done():
		_ = session.Close()
		return nil, ctx.Err()
	case runErr := <-done:
		if runErr != nil && stdout.Len() == 0 {
			return nil, fmt.Errorf("F5OS ConfD SSH query failed: %w (%s)", runErr, strings.TrimSpace(stderr.String()))
		}
	}

	info := ParseConfDSystemOutput(stdout.String())
	info.Source = fmt.Sprintf("f5os: %s (ConfD SSH)", host)
	info.DeriveRole()
	info.PopulateCaseAttributes()

	if info.Version == "" && info.PreferredSerialNumber() == "" && info.Hostname == "" && info.PartitionName == "" {
		return nil, fmt.Errorf("could not parse F5OS version or hardware details from ConfD SSH output")
	}
	return info, nil
}

// ParseConfDSystemOutput extracts version, hostname, partition, and component serial fields
// from F5OS ConfD CLI output (`show system version`, `show system state`, `show components`).
func ParseConfDSystemOutput(output string) *SystemInfo {
	info := &SystemInfo{}
	var curComp *Component

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "---") {
			continue
		}

		// ConfD key-value style: "system version service-version 1.8.2-28311" or "service-version : 1.8.2-28311"
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			// Check "components component <name>"
			if len(fields) >= 3 && strings.EqualFold(fields[0], "components") && strings.EqualFold(fields[1], "component") {
				name := strings.Trim(fields[2], `"'`)
				info.Components = append(info.Components, Component{Name: name})
				curComp = &info.Components[len(info.Components)-1]
				continue
			}

			// Parse key value pairs separated by whitespace or ':'
			key := ""
			val := ""
			if idx := strings.Index(line, ":"); idx > 0 {
				kPart := strings.Fields(line[:idx])
				if len(kPart) > 0 {
					key = strings.ToLower(kPart[len(kPart)-1])
					val = strings.TrimSpace(line[idx+1:])
				}
			}
			if key == "" && len(fields) >= 2 {
				key = strings.ToLower(fields[len(fields)-2])
				val = strings.TrimSpace(fields[len(fields)-1])
			}
			val = strings.Trim(val, `"'`)
			if isPlaceholder(val) {
				continue
			}

			switch key {
			case "service-version":
				if info.ServiceVersion == "" {
					info.ServiceVersion = val
				}
			case "os-version":
				if info.OSVersion == "" {
					info.OSVersion = val
				}
			case "blade-os-version":
				if info.BladeOSVersion == "" {
					info.BladeOSVersion = val
				}
			case "controller-os-version":
				if info.ControllerOSVersion == "" {
					info.ControllerOSVersion = val
				}
			case "iso-version":
				if info.ISOVersion == "" {
					info.ISOVersion = val
				}
			case "hostname":
				if info.Hostname == "" {
					info.Hostname = val
				}
			case "partition-name":
				if info.PartitionName == "" {
					info.PartitionName = val
				}
			case "partition-id":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && info.PartitionID == 0 {
					info.PartitionID = n
				}
			case "controller-description":
				if info.ControllerDescription == "" {
					info.ControllerDescription = val
				}
			case "chassis-serial", "serial-number":
				if info.ChassisSerialNumber == "" {
					info.ChassisSerialNumber = val
				}
			case "serial-no":
				if curComp != nil && curComp.SerialNo == "" {
					curComp.SerialNo = val
				} else if info.ChassisSerialNumber == "" {
					info.ChassisSerialNumber = val
				}
			case "part-no":
				if curComp != nil && curComp.PartNo == "" {
					curComp.PartNo = val
				}
			}
		}
	}
	return info
}
