package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"myf5-cli/pkg/auth"
	"myf5-cli/pkg/bigip"
	"myf5-cli/pkg/f5os"
	"myf5-cli/pkg/progress"
)

func printF5OSUsage() {
	fmt.Println(`myf5 f5os - Manage F5OS Appliances (rSeries F5OS-A, VELOS Controller & Partition)

USAGE:
    myf5 f5os ready <host> [--json]
    myf5 f5os info <host> [--method auto|rest|ssh] [--json]
    myf5 f5os serial <host> [--method auto|rest|ssh] [--json]
    myf5 f5os qkview <host> [--dest <path>] [--filename <name>] [--exclude-cores] [--max-file-size <MB>] [--keep-remote] [--list] [--method auto|rest|scp] [--json]
    myf5 f5os push <host> <file> [--dest <remote-dir>] [--method auto|rest|scp] [--json]
    myf5 f5os pull <host> <remote-file> [-o <local-dest>] [--method auto|rest|scp] [--json]
    myf5 f5os ls <host> [path] [--images] [--json]

OPTIONS:
    --user <username>       F5OS username (default: F5OS_USER or admin)
    --port <port>           RESTCONF port override (default: auto 8888 -> 443)
    --ssh-port <port>       SSH/SCP port override (default: 22)
    -i, --identity <path>   SSH private key file (or F5OS_KEY)
    --known-hosts <path>    OpenSSH known_hosts file (strict by default; or F5OS_KNOWN_HOSTS)
    --ca-cert <path>        PEM CA certificate bundle (or F5OS_CA_CERT)
    --tls-pin <sha256>      Exact leaf cert SHA-256 fingerprint (or F5OS_TLS_PIN)
    --cert <cert-path>      TLS client certificate for mTLS (or F5OS_CERT)
    --cert-key <key-path>   TLS client private key for mTLS (or F5OS_CERT_KEY)
    --insecure              Disable TLS certificate and SSH host-key verification (labs only)
    --method <method>       Transport method: auto, rest, scp (or ssh for info/serial)
    --dest, -o <path>       Destination directory or file path
    --filename <name>       Custom remote QKView filename (default: auto-generated .tgz)
    --exclude-cores         Exclude core files during QKView capture
    --max-file-size <MB>    Limit QKView archive size in MB
    --keep-remote           Keep generated QKView on F5OS appliance after download
    --list                  List existing QKViews on F5OS appliance (with qkview)
    --images                List imported tenant images (with ls)
    --json                  Output machine-readable JSON

ENVIRONMENT VARIABLES:
    F5OS_USER, F5OS_PASSWORD, F5OS_PORT, F5OS_SSH_PORT, F5OS_KEY,
    F5OS_KNOWN_HOSTS, F5OS_CA_CERT, F5OS_TLS_PIN, F5OS_CERT, F5OS_CERT_KEY

SECURITY:
    TLS certificate verification and SSH known_hosts verification are STRICT by default.
    Use --tls-pin or --ca-cert for self-signed F5OS appliances; pass --insecure only for ephemeral labs.
    CLI secret flags (--password, --token, --secret) are strictly rejected.`)
}

type f5osResolvedCreds struct {
	User       string
	Password   string
	Port       int
	SSHPort    int
	Identity   string
	KnownHosts string
	CACert     string
	TLSPin     string
	Cert       string
	CertKey    string
}

func resolveF5OSCreds(user string, port, sshPort int, identity, knownHosts, caCert, tlsPin, cert, certKey string) f5osResolvedCreds {
	out := f5osResolvedCreds{
		User:       strings.TrimSpace(user),
		Password:   os.Getenv("F5OS_PASSWORD"),
		Port:       port,
		SSHPort:    sshPort,
		Identity:   strings.TrimSpace(identity),
		KnownHosts: strings.TrimSpace(knownHosts),
		CACert:     strings.TrimSpace(caCert),
		TLSPin:     strings.TrimSpace(tlsPin),
		Cert:       strings.TrimSpace(cert),
		CertKey:    strings.TrimSpace(certKey),
	}
	if out.User == "" {
		out.User = strings.TrimSpace(os.Getenv("F5OS_USER"))
	}
	if out.User == "" {
		out.User = "admin"
	}
	if out.Port == 0 {
		if envPort := strings.TrimSpace(os.Getenv("F5OS_PORT")); envPort != "" {
			if p, err := bigip.ValidatePort(envPort); err == nil {
				out.Port = p
			}
		}
	}
	if out.SSHPort == 0 {
		if envSSHPort := strings.TrimSpace(os.Getenv("F5OS_SSH_PORT")); envSSHPort != "" {
			if p, err := bigip.ValidatePort(envSSHPort); err == nil {
				out.SSHPort = p
			}
		}
	}
	if out.Identity == "" {
		out.Identity = strings.TrimSpace(os.Getenv("F5OS_KEY"))
	}
	if out.KnownHosts == "" {
		out.KnownHosts = strings.TrimSpace(os.Getenv("F5OS_KNOWN_HOSTS"))
	}
	if out.CACert == "" {
		out.CACert = strings.TrimSpace(os.Getenv("F5OS_CA_CERT"))
	}
	if out.TLSPin == "" {
		out.TLSPin = strings.TrimSpace(os.Getenv("F5OS_TLS_PIN"))
	}
	if out.Cert == "" {
		out.Cert = strings.TrimSpace(os.Getenv("F5OS_CERT"))
	}
	if out.CertKey == "" {
		out.CertKey = strings.TrimSpace(os.Getenv("F5OS_CERT_KEY"))
	}
	return out
}

func promptF5OSPasswordIfNeeded(host string, creds *f5osResolvedCreds, allowSSHKeyWithoutPW bool) []byte {
	pw := creds.Password
	if pw == "" && creds.Cert == "" {
		if allowSSHKeyWithoutPW && (creds.Identity != "" || hasDefaultSSHAuth()) {
			return nil
		}
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Printf("Enter F5OS password for %s@%s: ", creds.User, host)
			bytePw, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err == nil {
				pw = strings.TrimRight(string(bytePw), "\r\n")
				auth.ZeroBytes(bytePw)
				if pw != "" {
					if err := bigip.ValidateAppliancePassword(pw); err != nil {
						fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
						exitFunc(1)
					}
				}
			}
		}
	}
	creds.Password = pw
	if pw == "" {
		return nil
	}
	return []byte(pw)
}

func cloneSecretBytes(src []byte) []byte {
	if len(src) == 0 {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}

func newF5OSClientFromCreds(host string, creds f5osResolvedCreds, pwBytes []byte, insecure bool) (*f5os.Client, error) {
	return f5os.NewClientWithOptions(f5os.ClientOptions{
		Host:           host,
		Port:           creds.Port,
		Username:       creds.User,
		Password:       creds.Password,
		PasswordBytes:  cloneSecretBytes(pwBytes),
		SkipTLSVerify:  insecure,
		CACertPath:     creds.CACert,
		TLSPinSHA256:   creds.TLSPin,
		ClientCertPath: creds.Cert,
		ClientKeyPath:  creds.CertKey,
	})
}

func fetchF5OSSystemInfo(ctx context.Context, host string, creds f5osResolvedCreds, pwBytes []byte, method string, insecure bool) (*f5os.SystemInfo, error) {
	runSSH := func() (*f5os.SystemInfo, error) {
		scpOpts := f5os.SCPOptions{
			Host:                  host,
			Port:                  creds.SSHPort,
			Username:              creds.User,
			Password:              creds.Password,
			PasswordBytes:         cloneSecretBytes(pwBytes),
			KeyPath:               creds.Identity,
			KnownHostsPath:        creds.KnownHosts,
			InsecureIgnoreHostKey: insecure,
			Timeout:               30 * time.Second,
		}
		defer scpOpts.Zero()
		return f5os.GetSystemInfoSSH(ctx, scpOpts)
	}
	runREST := func() (*f5os.SystemInfo, error) {
		c, err := newF5OSClientFromCreds(host, creds, pwBytes, insecure)
		if err != nil {
			return nil, err
		}
		defer c.Zero()
		return c.GetSystemInfo(ctx)
	}

	switch method {
	case "ssh", "scp":
		return runSSH()
	case "rest":
		return runREST()
	default:
		hasRestAuth := creds.Password != "" || len(pwBytes) > 0 || creds.Cert != ""
		if creds.Identity != "" && !hasRestAuth {
			info, sshErr := runSSH()
			if sshErr == nil {
				return info, nil
			}
			return nil, sshErr
		}
		info, restErr := runREST()
		if restErr == nil || ctx.Err() != nil {
			return info, restErr
		}
		if creds.Identity != "" || creds.Password != "" || len(pwBytes) > 0 || hasDefaultSSHAuth() {
			sshInfo, sshErr := runSSH()
			if sshErr == nil {
				return sshInfo, nil
			}
			return nil, fmt.Errorf("F5OS RESTCONF error: %w; ConfD SSH error: %v", restErr, sshErr)
		}
		return nil, restErr
	}
}

func handleF5OS(ctx context.Context, args []string) {
	if len(args) == 0 {
		printF5OSUsage()
		exitFunc(1)
		return
	}
	if isHelpFlag(args[0]) {
		printF5OSUsage()
		return
	}

	action := strings.ToLower(args[0])
	actionArgs := args[1:]
	if len(actionArgs) == 1 && isHelpFlag(actionArgs[0]) {
		printF5OSUsage()
		return
	}

	var positional []string
	user := ""
	port := 0
	sshPort := 0
	method := "auto"
	destPath := ""
	filename := ""
	keyPath := ""
	knownHostsPath := ""
	caCertPath := ""
	tlsPin := ""
	certPath := ""
	certKeyPath := ""
	insecure := false
	excludeCores := false
	maxFileSize := 0
	keepRemote := false
	listOnly := false
	listImages := false
	jsonOutput := false

	for i := 0; i < len(actionArgs); i++ {
		arg := actionArgs[i]
		if arg == "--" {
			positional = append(positional, actionArgs[i+1:]...)
			break
		} else if arg == "--password" || arg == "--pass" || arg == "-P" || arg == "--token" || arg == "--secret" || arg == "--ssh-passphrase" {
			rejectSecretFlag(arg)
		} else if arg == "--user" || arg == "-u" {
			user = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--user=") {
			user = strings.TrimPrefix(arg, "--user=")
		} else if arg == "--port" || arg == "-p" {
			pStr := requireFlagValue(actionArgs, i, arg)
			p, err := bigip.ValidatePort(pStr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
				exitFunc(1)
			}
			port = p
			i++
		} else if strings.HasPrefix(arg, "--port=") {
			p, err := bigip.ValidatePort(strings.TrimPrefix(arg, "--port="))
			if err != nil {
				fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
				exitFunc(1)
			}
			port = p
		} else if arg == "--ssh-port" {
			pStr := requireFlagValue(actionArgs, i, arg)
			p, err := bigip.ValidatePort(pStr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
				exitFunc(1)
			}
			sshPort = p
			i++
		} else if strings.HasPrefix(arg, "--ssh-port=") {
			p, err := bigip.ValidatePort(strings.TrimPrefix(arg, "--ssh-port="))
			if err != nil {
				fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
				exitFunc(1)
			}
			sshPort = p
		} else if arg == "--method" || arg == "-m" {
			method = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--method=") {
			method = strings.TrimPrefix(arg, "--method=")
		} else if arg == "--output" || arg == "-o" || arg == "--dest" || arg == "-d" {
			destPath = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--output=") {
			destPath = strings.TrimPrefix(arg, "--output=")
		} else if strings.HasPrefix(arg, "--dest=") {
			destPath = strings.TrimPrefix(arg, "--dest=")
		} else if arg == "--filename" || arg == "-f" {
			filename = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--filename=") {
			filename = strings.TrimPrefix(arg, "--filename=")
		} else if arg == "--identity" || arg == "-i" {
			keyPath = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--identity=") {
			keyPath = strings.TrimPrefix(arg, "--identity=")
		} else if arg == "--known-hosts" {
			knownHostsPath = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--known-hosts=") {
			knownHostsPath = strings.TrimPrefix(arg, "--known-hosts=")
		} else if arg == "--ca-cert" {
			caCertPath = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--ca-cert=") {
			caCertPath = strings.TrimPrefix(arg, "--ca-cert=")
		} else if arg == "--tls-pin" {
			tlsPin = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--tls-pin=") {
			tlsPin = strings.TrimPrefix(arg, "--tls-pin=")
		} else if arg == "--cert" {
			certPath = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--cert=") {
			certPath = strings.TrimPrefix(arg, "--cert=")
		} else if arg == "--cert-key" || arg == "--key-file" {
			certKeyPath = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--cert-key=") {
			certKeyPath = strings.TrimPrefix(arg, "--cert-key=")
		} else if strings.HasPrefix(arg, "--key-file=") {
			certKeyPath = strings.TrimPrefix(arg, "--key-file=")
		} else if arg == "--insecure" {
			insecure = true
		} else if arg == "--exclude-cores" {
			excludeCores = true
		} else if arg == "--max-file-size" {
			valStr := requireFlagValue(actionArgs, i, arg)
			v, err := strconv.Atoi(valStr)
			if err != nil || v <= 0 {
				fmt.Fprintf(os.Stderr, "[ERROR] Invalid --max-file-size %q: must be a positive integer (MB)\n", valStr)
				exitFunc(1)
			}
			maxFileSize = v
			i++
		} else if strings.HasPrefix(arg, "--max-file-size=") {
			valStr := strings.TrimPrefix(arg, "--max-file-size=")
			v, err := strconv.Atoi(valStr)
			if err != nil || v <= 0 {
				fmt.Fprintf(os.Stderr, "[ERROR] Invalid --max-file-size %q: must be a positive integer (MB)\n", valStr)
				exitFunc(1)
			}
			maxFileSize = v
		} else if arg == "--keep-remote" || arg == "--no-delete" || arg == "--no-cleanup" {
			keepRemote = true
		} else if arg == "--list" {
			listOnly = true
		} else if arg == "--images" {
			listImages = true
		} else if arg == "--json" {
			jsonOutput = true
		} else if strings.HasPrefix(arg, "-") {
			fmt.Fprintf(os.Stderr, "[ERROR] Unknown flag %q\n", arg)
			exitFunc(1)
		} else {
			positional = append(positional, arg)
		}
	}

	method = strings.ToLower(strings.TrimSpace(method))
	switch method {
	case "auto", "rest", "restconf", "scp", "ssh":
		if method == "restconf" {
			method = "rest"
		}
	default:
		fmt.Fprintf(os.Stderr, "[ERROR] Invalid F5OS method %q. Valid methods: auto, rest, scp, ssh\n", method)
		exitFunc(1)
	}

	switch action {
	case "ready":
		if len(positional) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 f5os ready <host> [--user <user>] [--port <port>] [--tls-pin <sha256> | --ca-cert <path> | --insecure] [--json]")
			exitFunc(1)
			return
		}
		host := positional[0]
		creds := resolveF5OSCreds(user, port, sshPort, keyPath, knownHostsPath, caCertPath, tlsPin, certPath, certKeyPath)
		pwBytes := promptF5OSPasswordIfNeeded(host, &creds, false)
		defer auth.ZeroBytes(pwBytes)

		c, err := newF5OSClientFromCreds(host, creds, pwBytes, insecure)
		checkErr(ctx, err, "Failed to initialize F5OS client")
		defer c.Zero()

		info, err := c.Ready(ctx)
		checkErr(ctx, err, "F5OS ready check failed")

		if jsonOutput {
			res := map[string]any{
				"host":    host,
				"ready":   true,
				"role":    info.Role,
				"version": info.Version,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				checkErr(ctx, err, "Failed to encode JSON")
			}
			return
		}
		fmt.Printf("F5OS appliance at %s is READY (%s, version %s).\n", host, info.Role, info.Version)

	case "info", "sysinfo", "system-info":
		if len(positional) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 f5os info <host> [--method auto|rest|ssh] [--json]")
			exitFunc(1)
			return
		}
		host := positional[0]
		creds := resolveF5OSCreds(user, port, sshPort, keyPath, knownHostsPath, caCertPath, tlsPin, certPath, certKeyPath)
		pwBytes := promptF5OSPasswordIfNeeded(host, &creds, method == "ssh" || method == "scp" || creds.Identity != "")
		defer auth.ZeroBytes(pwBytes)

		info, err := fetchF5OSSystemInfo(ctx, host, creds, pwBytes, method, insecure)
		checkErr(ctx, err, fmt.Sprintf("Failed to retrieve F5OS system info from %s", host))
		if jsonOutput {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(info); err != nil {
				checkErr(ctx, err, "Failed to encode JSON")
			}
		} else {
			fmt.Print(info.Summary())
		}

	case "serial", "sn", "serialnumber":
		if len(positional) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 f5os serial <host> [--method auto|rest|ssh] [--json]")
			exitFunc(1)
			return
		}
		host := positional[0]
		creds := resolveF5OSCreds(user, port, sshPort, keyPath, knownHostsPath, caCertPath, tlsPin, certPath, certKeyPath)
		pwBytes := promptF5OSPasswordIfNeeded(host, &creds, method == "ssh" || method == "scp" || creds.Identity != "")
		defer auth.ZeroBytes(pwBytes)

		info, err := fetchF5OSSystemInfo(ctx, host, creds, pwBytes, method, insecure)
		checkErr(ctx, err, fmt.Sprintf("Failed to retrieve F5OS serial from %s", host))
		sn := info.PreferredSerialNumber()
		if jsonOutput {
			res := map[string]string{
				"serialNumber":        sn,
				"chassisSerialNumber": info.ChassisSerialNumber,
				"role":                info.Role,
				"partitionName":       info.PartitionName,
				"source":              info.Source,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				checkErr(ctx, err, "Failed to encode JSON")
			}
		} else {
			if sn != "" {
				fmt.Println(sn)
			} else {
				fmt.Fprintln(os.Stderr, "[WARNING] No F5OS hardware serial number found.")
				exitFunc(1)
			}
		}

	case "qkview":
		if len(positional) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 f5os qkview <host> [--dest <path>] [--filename <name>] [--exclude-cores] [--max-file-size <MB>] [--keep-remote] [--list] [--method auto|rest|scp] [--json]")
			exitFunc(1)
			return
		}
		host := positional[0]
		creds := resolveF5OSCreds(user, port, sshPort, keyPath, knownHostsPath, caCertPath, tlsPin, certPath, certKeyPath)
		pwBytes := promptF5OSPasswordIfNeeded(host, &creds, false)
		defer auth.ZeroBytes(pwBytes)

		c, err := newF5OSClientFromCreds(host, creds, pwBytes, insecure)
		checkErr(ctx, err, "Failed to initialize F5OS client")
		defer c.Zero()

		if listOnly {
			entries, err := c.ListQKViews(ctx)
			checkErr(ctx, err, fmt.Sprintf("Failed to list F5OS QKViews on %s", host))
			if jsonOutput {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(entries); err != nil {
					checkErr(ctx, err, "Failed to encode JSON")
				}
				return
			}
			if len(entries) == 0 {
				fmt.Printf("No QKView files found on %s.\n", host)
				return
			}
			fmt.Printf("QKViews on %s (%d):\n", host, len(entries))
			for _, e := range entries {
				if e.Date != "" {
					fmt.Printf("  %-52s  %s\n", e.Filename, e.Date)
				} else {
					fmt.Printf("  %s\n", e.Filename)
				}
			}
			return
		}

		reqFilename := filename
		if reqFilename == "" && destPath != "" {
			lowerDest := strings.ToLower(destPath)
			if strings.HasSuffix(lowerDest, ".tgz") || strings.HasSuffix(lowerDest, ".tar.gz") {
				reqFilename = filepath.Base(destPath)
			}
		}

		var spinner *progress.Spinner
		if !jsonOutput {
			spinner = progress.NewSpinner(fmt.Sprintf("Capturing diagnostic QKView on F5OS %s", host))
			spinner.Start()
		}

		remoteFilename, err := c.CaptureQKView(ctx, f5os.QKViewCaptureOptions{
			Filename:     reqFilename,
			ExcludeCores: excludeCores,
			MaxFileSize:  maxFileSize,
		})
		if err != nil {
			if spinner != nil {
				spinner.Fail(fmt.Sprintf("F5OS QKView capture failed: %v", err))
			}
			checkErr(ctx, err, "F5OS QKView capture failed")
		}

		finalStatus, err := c.WaitForQKView(ctx, 2*time.Second, func(st f5os.QKViewStatus) {
			if spinner != nil {
				msg := fmt.Sprintf("Capturing F5OS QKView %s (%d%% - %s)", remoteFilename, st.Percent, st.Status)
				if st.Message != "" {
					msg = fmt.Sprintf("Capturing F5OS QKView %s (%d%% - %s: %s)", remoteFilename, st.Percent, st.Status, st.Message)
				}
				spinner.SetMessage(msg)
			}
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				if spinner != nil {
					spinner.Abort("F5OS QKView capture cancelled (cancel RPC sent).")
				}
				fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
				exitFunc(130)
				return
			}
			if spinner != nil {
				spinner.Fail(fmt.Sprintf("F5OS QKView capture failed: %v", err))
			}
			checkErr(ctx, err, "F5OS QKView capture failed")
		}
		if finalStatus != nil && finalStatus.Filename != "" {
			remoteFilename = f5os.NormalizeQKViewFilename(finalStatus.Filename)
		}
		if spinner != nil {
			spinner.Success(fmt.Sprintf("F5OS QKView captured: diags/shared/qkview/%s", remoteFilename))
		}

		localDest := filepath.Join(getDefaultDownloadsDir(), remoteFilename)
		if destPath != "" {
			if fi, statErr := os.Stat(destPath); statErr == nil && fi.IsDir() {
				localDest = filepath.Join(destPath, remoteFilename)
			} else {
				localDest = destPath
			}
		}

		txMethod := f5os.MethodAuto
		switch method {
		case "rest":
			txMethod = f5os.MethodREST
		case "scp", "ssh":
			txMethod = f5os.MethodSCP
		}

		txOpts := f5os.TransferOptions{
			Method:                txMethod,
			Port:                  creds.Port,
			SSHPort:               creds.SSHPort,
			Username:              creds.User,
			Password:              creds.Password,
			PasswordBytes:         cloneSecretBytes(pwBytes),
			SkipTLSVerify:         insecure,
			CACertPath:            creds.CACert,
			TLSPinSHA256:          creds.TLSPin,
			ClientCertPath:        creds.Cert,
			ClientKeyPath:         creds.CertKey,
			IdentityFile:          creds.Identity,
			KnownHostsPath:        creds.KnownHosts,
			InsecureIgnoreHostKey: insecure,
		}
		defer txOpts.Zero()

		var bar *progress.Bar
		if !jsonOutput {
			bar = progress.NewBar(0, "Downloading F5OS QKView")
		}
		dlLogFn := func(format string, a ...any) {
			if bar != nil {
				bar.Abort("Primary download failed")
				fmt.Printf("\n[FAILOVER] "+format+"\n", a...)
				bar = progress.NewBar(0, "Downloading via fallback")
			}
		}
		savedPath, usedMethod, err := f5os.DownloadQKViewWithFailover(ctx, host, remoteFilename, localDest, txOpts, dlLogFn, func(transferred, total int64) {
			if bar != nil {
				bar.Total = total
				bar.Update(transferred)
			}
		})
		if err != nil {
			if bar != nil {
				bar.Abort(fmt.Sprintf("Download failed: %v", err))
			}
			checkErr(ctx, err, "F5OS QKView download failed")
		}
		if bar != nil {
			bar.Finish(fmt.Sprintf("F5OS QKView saved (%s) to %s", strings.ToUpper(string(usedMethod)), savedPath))
		}

		cleanedUp := false
		if !keepRemote {
			if delErr := c.DeleteQKView(ctx, remoteFilename); delErr != nil {
				fmt.Fprintf(os.Stderr, "[WARNING] Failed to delete remote F5OS QKView %s: %v\n", remoteFilename, delErr)
			} else {
				cleanedUp = true
				if !jsonOutput {
					fmt.Printf("Remote F5OS QKView %s cleaned up.\n", remoteFilename)
				}
			}
		} else if !jsonOutput {
			fmt.Printf("Remote F5OS QKView preserved at diags/shared/qkview/%s (--keep-remote).\n", remoteFilename)
		}

		if jsonOutput {
			res := map[string]any{
				"host":           host,
				"remoteFilename": remoteFilename,
				"localPath":      savedPath,
				"method":         string(usedMethod),
				"remoteDeleted":  cleanedUp,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				checkErr(ctx, err, "Failed to encode JSON")
			}
		}

	case "push", "upload":
		if len(positional) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 f5os push <host> <local-file> [--dest <remote-dir>] [--method auto|rest|scp] [--json]")
			exitFunc(1)
			return
		}
		host := positional[0]
		localFile := positional[1]
		fi, statErr := os.Stat(localFile)
		if statErr != nil || fi.IsDir() {
			fmt.Fprintf(os.Stderr, "[ERROR] Local file %q does not exist or is a directory\n", localFile)
			exitFunc(1)
			return
		}

		creds := resolveF5OSCreds(user, port, sshPort, keyPath, knownHostsPath, caCertPath, tlsPin, certPath, certKeyPath)
		pwBytes := promptF5OSPasswordIfNeeded(host, &creds, method == "scp" || method == "ssh" || creds.Identity != "")
		defer auth.ZeroBytes(pwBytes)

		// Detect role when destination is omitted so VELOS Partition routes to images/ and Controller/rSeries to images/staging/ or images/tenant/
		detectedRole := ""
		if destPath == "" && method != "scp" && method != "ssh" && (creds.Password != "" || len(pwBytes) > 0 || creds.Cert != "") {
			if c, cErr := newF5OSClientFromCreds(host, creds, pwBytes, insecure); cErr == nil {
				if readyInfo, rErr := c.Ready(ctx); rErr == nil && readyInfo != nil {
					detectedRole = readyInfo.Role
				}
				c.Zero()
			}
		}

		txMethod := f5os.MethodAuto
		switch method {
		case "rest":
			txMethod = f5os.MethodREST
		case "scp", "ssh":
			txMethod = f5os.MethodSCP
		}

		txOpts := f5os.TransferOptions{
			Method:                txMethod,
			Role:                  detectedRole,
			DestDir:               destPath,
			Port:                  creds.Port,
			SSHPort:               creds.SSHPort,
			Username:              creds.User,
			Password:              creds.Password,
			PasswordBytes:         cloneSecretBytes(pwBytes),
			SkipTLSVerify:         insecure,
			CACertPath:            creds.CACert,
			TLSPinSHA256:          creds.TLSPin,
			ClientCertPath:        creds.Cert,
			ClientKeyPath:         creds.CertKey,
			IdentityFile:          creds.Identity,
			KnownHostsPath:        creds.KnownHosts,
			InsecureIgnoreHostKey: insecure,
		}
		defer txOpts.Zero()

		var bar *progress.Bar
		if !jsonOutput {
			bar = progress.NewBar(fi.Size(), fmt.Sprintf("Pushing %s to F5OS %s", filepath.Base(localFile), host))
		}
		logFn := func(format string, a ...any) {
			if bar != nil {
				bar.Abort("Primary upload failed")
				fmt.Printf("\n[FAILOVER] "+format+"\n", a...)
				bar = progress.NewBar(fi.Size(), "Uploading via fallback")
			}
		}
		remotePath, usedMethod, err := f5os.PushFileWithFailover(ctx, host, localFile, txOpts, logFn, func(transferred, total int64) {
			if bar != nil {
				bar.Total = total
				bar.Update(transferred)
			}
		})
		if err != nil {
			if bar != nil {
				bar.Abort(fmt.Sprintf("Push failed: %v", err))
			}
			checkErr(ctx, err, "F5OS file push failed")
		}
		if bar != nil {
			bar.Finish(fmt.Sprintf("Uploaded via %s to %s", strings.ToUpper(string(usedMethod)), remotePath))
		}
		if jsonOutput {
			res := map[string]any{
				"host":       host,
				"localPath":  localFile,
				"remotePath": remotePath,
				"method":     string(usedMethod),
				"bytes":      fi.Size(),
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				checkErr(ctx, err, "Failed to encode JSON")
			}
		}

	case "pull", "download", "fetch":
		if len(positional) != 2 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 f5os pull <host> <remote-file> [-o <local-dest>] [--method auto|rest|scp] [--json]")
			exitFunc(1)
			return
		}
		host := positional[0]
		remoteFile := positional[1]

		creds := resolveF5OSCreds(user, port, sshPort, keyPath, knownHostsPath, caCertPath, tlsPin, certPath, certKeyPath)
		pwBytes := promptF5OSPasswordIfNeeded(host, &creds, method == "scp" || method == "ssh" || creds.Identity != "")
		defer auth.ZeroBytes(pwBytes)

		baseName := f5os.NormalizeQKViewFilename(remoteFile)
		if baseName == "" {
			baseName = filepath.Base(remoteFile)
		}
		localDest := filepath.Join(getDefaultDownloadsDir(), baseName)
		if destPath != "" {
			if fi, statErr := os.Stat(destPath); statErr == nil && fi.IsDir() {
				localDest = filepath.Join(destPath, baseName)
			} else {
				localDest = destPath
			}
		}

		txMethod := f5os.MethodAuto
		switch method {
		case "rest":
			txMethod = f5os.MethodREST
		case "scp", "ssh":
			txMethod = f5os.MethodSCP
		}

		txOpts := f5os.TransferOptions{
			Method:                txMethod,
			Port:                  creds.Port,
			SSHPort:               creds.SSHPort,
			Username:              creds.User,
			Password:              creds.Password,
			PasswordBytes:         cloneSecretBytes(pwBytes),
			SkipTLSVerify:         insecure,
			CACertPath:            creds.CACert,
			TLSPinSHA256:          creds.TLSPin,
			ClientCertPath:        creds.Cert,
			ClientKeyPath:         creds.CertKey,
			IdentityFile:          creds.Identity,
			KnownHostsPath:        creds.KnownHosts,
			InsecureIgnoreHostKey: insecure,
		}
		defer txOpts.Zero()

		var bar *progress.Bar
		if !jsonOutput {
			bar = progress.NewBar(0, fmt.Sprintf("Downloading %s from F5OS %s", baseName, host))
		}
		logFn := func(format string, a ...any) {
			if bar != nil {
				bar.Abort("Primary download failed")
				fmt.Printf("\n[FAILOVER] "+format+"\n", a...)
				bar = progress.NewBar(0, "Downloading via fallback")
			}
		}
		savedPath, usedMethod, err := f5os.DownloadFileWithFailover(ctx, host, remoteFile, localDest, txOpts, logFn, func(transferred, total int64) {
			if bar != nil {
				bar.Total = total
				bar.Update(transferred)
			}
		})
		if err != nil {
			if bar != nil {
				bar.Abort(fmt.Sprintf("Download failed: %v", err))
			}
			checkErr(ctx, err, "F5OS file download failed")
		}
		if bar != nil {
			bar.Finish(fmt.Sprintf("Downloaded via %s to %s", strings.ToUpper(string(usedMethod)), savedPath))
		}
		if jsonOutput {
			res := map[string]any{
				"host":       host,
				"remotePath": remoteFile,
				"localPath":  savedPath,
				"method":     string(usedMethod),
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				checkErr(ctx, err, "Failed to encode JSON")
			}
		}

	case "ls", "list":
		if len(positional) < 1 || len(positional) > 2 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 f5os ls <host> [path] [--images] [--json]")
			exitFunc(1)
			return
		}
		host := positional[0]
		remoteDir := "images"
		if len(positional) == 2 {
			remoteDir = positional[1]
		}

		creds := resolveF5OSCreds(user, port, sshPort, keyPath, knownHostsPath, caCertPath, tlsPin, certPath, certKeyPath)
		pwBytes := promptF5OSPasswordIfNeeded(host, &creds, false)
		defer auth.ZeroBytes(pwBytes)

		c, err := newF5OSClientFromCreds(host, creds, pwBytes, insecure)
		checkErr(ctx, err, "Failed to initialize F5OS client")
		defer c.Zero()

		if listImages {
			imgs, err := c.ListTenantImages(ctx)
			checkErr(ctx, err, fmt.Sprintf("Failed to list F5OS tenant images on %s", host))
			if jsonOutput {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(imgs); err != nil {
					checkErr(ctx, err, "Failed to encode JSON")
				}
				return
			}
			if len(imgs) == 0 {
				fmt.Printf("No tenant images found on %s.\n", host)
				return
			}
			fmt.Printf("Tenant images on %s (%d):\n", host, len(imgs))
			for _, img := range imgs {
				fmt.Printf("  %-44s  %-10s  %-10s  %s\n", img.Name, img.Type, img.Status, img.Size)
			}
			return
		}

		entries, err := c.ListFiles(ctx, remoteDir)
		if errors.Is(err, f5os.ErrRemotePathNotFound) {
			entries = []f5os.FileEntry{}
			err = nil
		}
		checkErr(ctx, err, fmt.Sprintf("Failed to list F5OS path %q on %s", remoteDir, host))
		if jsonOutput {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(entries); err != nil {
				checkErr(ctx, err, "Failed to encode JSON")
			}
			return
		}
		if len(entries) == 0 {
			fmt.Printf("No entries in %s on %s.\n", remoteDir, host)
			return
		}
		fmt.Printf("Files in %s on %s (%d):\n", remoteDir, host, len(entries))
		for _, e := range entries {
			if e.Date != "" {
				fmt.Printf("  %-52s  %s\n", e.Name, e.Date)
			} else {
				fmt.Printf("  %s\n", e.Name)
			}
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown f5os action '%s'. Run 'myf5 f5os --help' for usage.\n", action)
		exitFunc(1)
	}
}
