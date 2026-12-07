package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"myf5-cli/pkg/auth"
	"myf5-cli/pkg/client"
)

func printDoctorUsage() {
	_, _ = io.WriteString(os.Stdout, `myf5 doctor - Diagnose credentials, proxy egress, DNS, firewall egress, OAuth and API health

Runs a full end-to-end audit:
    1. Credential presence and file permissions
    2. Outbound proxy configuration
    3. DNS resolution and TCP 443 reachability
    4. OAuth2 token acquisition (MyF5 and, if configured, iHealth)
    5. Authenticated read-only probes of the real API endpoints

Steps 4 and 5 are what distinguish a credential problem from a gateway
routing problem: reachability alone only proves a host accepted a TCP
connection, not that it will honour a token or route a request path.

USAGE:
    myf5 doctor [--configure | init] [--profile <name>] [--no-prompt] [--proxy <url>]

OPTIONS:
    --configure, --init, init   Interactively paste and save MyF5 & optional iHealth
                                client_id / client_secret pairs to the private
                                credentials file (~/.f5api_credentials on macOS/Linux;
                                %USERPROFILE%\.f5api_credentials on Windows)
    --profile <name>            Credentials profile to audit or configure (default: default)
    --no-prompt                 Never prompt interactively even when attached to a TTY
    --explain                   Print every diagnostic scenario doctor can report, with
                                the exact message and remediation text for each, without
                                contacting any network service. Use this to see what a
                                given failure will look like before you hit it.

SECURITY:
    Client secrets are read with terminal echo suppressed and scrubbed from memory.
    On macOS/Linux, the file is written atomically with POSIX mode 0600.
    On Windows, the file is written atomically with a protected NTFS DACL granting
    read/write access exclusively to the current user (equivalent to chmod 600).
    In non-interactive environments (CI, pipes), doctor runs strictly read-only.
`)
}

// promptDoctorSecret reads a secret with terminal echo disabled when reading from a TTY,
// or reads a trimmed line from reader when running in non-TTY / test mode.
func promptDoctorSecret(reader *bufio.Reader, in io.Reader, out io.Writer, label string) ([]byte, error) {
	fmt.Fprintf(out, "%s: ", label)
	if f, ok := in.(*os.File); ok && isTerminalFunc(int(f.Fd())) {
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(string(b))
		auth.ZeroBytes(b)
		if trimmed == "" {
			return nil, nil
		}
		return []byte(trimmed), nil
	}
	line, err := readWizardLine(reader)
	if err != nil && line == "" {
		return nil, err
	}
	if line == "" {
		return nil, nil
	}
	return []byte(line), nil
}

// runDoctorCredentialSetup interactively guides a user to paste MyF5 (and optional iHealth)
// client_id / client_secret pairs and writes them securely to the private credentials file.
func runDoctorCredentialSetup(in io.Reader, out io.Writer, profile, targetPath string) error {
	if profile == "" {
		profile = "default"
	}
	if targetPath == "" {
		var err error
		targetPath, err = auth.DefaultCredentialsPath()
		if err != nil {
			return err
		}
	}

	reader := bufio.NewReader(in)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "--- Interactive Credential Setup ---")
	fmt.Fprintf(out, "Target file : %s (profile: %s)\n", targetPath, profile)
	if runtime.GOOS == "windows" {
		fmt.Fprintln(out, "Protection  : Windows NTFS protected DACL (current user read/write only)")
	} else {
		fmt.Fprintln(out, "Protection  : POSIX mode 0600 (owner read/write only)")
	}
	fmt.Fprintln(out, "Secrets are masked while typing/pasting and never logged.")
	fmt.Fprintln(out)

	opts := auth.SaveOptions{
		Path:    targetPath,
		Profile: profile,
	}
	defer opts.Zero()

	// 1. MyF5 Cloud API credentials (downloads, cases)
	myf5ID, err := promptWithDefault(reader, out, "MyF5 client_id (Enter to skip)", "")
	if err != nil {
		return err
	}
	myf5ID = strings.TrimSpace(myf5ID)
	if myf5ID != "" {
		myf5Sec, sErr := promptDoctorSecret(reader, in, out, "MyF5 client_secret (masked)")
		if sErr != nil {
			return sErr
		}
		if len(myf5Sec) == 0 {
			return fmt.Errorf("MyF5 client_secret cannot be empty when client_id is provided")
		}
		opts.ClientID = myf5ID
		opts.ClientSecret = myf5Sec
	}

	// 2. Optional dedicated iHealth credentials (K000130498)
	ihAnswer, err := promptWithDefault(reader, out, "Configure separate F5 iHealth credentials (K000130498)? [y/N]", "n")
	if err != nil {
		return err
	}
	if strings.EqualFold(ihAnswer, "y") || strings.EqualFold(ihAnswer, "yes") {
		ihID, iErr := promptWithDefault(reader, out, "iHealth client_id", "")
		if iErr != nil {
			return iErr
		}
		ihID = strings.TrimSpace(ihID)
		if ihID != "" {
			ihSec, sErr := promptDoctorSecret(reader, in, out, "iHealth client_secret (masked)")
			if sErr != nil {
				return sErr
			}
			if len(ihSec) == 0 {
				return fmt.Errorf("iHealth client_secret cannot be empty when iHealth client_id is provided")
			}
			opts.IHealthClientID = ihID
			opts.IHealthClientSecret = ihSec
		}
	}

	if opts.ClientID == "" && opts.IHealthClientID == "" {
		fmt.Fprintln(out, "No credentials entered; private credentials file was not modified.")
		return nil
	}

	savedPath, secDesc, err := auth.SaveCredentials(opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "   [SAVED] Credentials written to %s (%s)\n\n", savedPath, secDesc)
	return nil
}

func handleDoctor(ctx context.Context, args []string) {
	configure := false
	noPrompt := false
	explain := false
	profile := "default"

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			printDoctorUsage()
			return
		case a == "--configure" || a == "--init" || a == "--setup" || a == "configure" || a == "init" || a == "setup":
			configure = true
		case a == "--explain" || a == "--scenarios" || a == "explain":
			explain = true
		case a == "--no-prompt":
			noPrompt = true
		case a == "--profile":
			profile = requireFlagValue(args, i, a)
			i++
		case strings.HasPrefix(a, "--profile="):
			profile = strings.TrimPrefix(a, "--profile=")
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "[ERROR] Unknown flag %q. Run 'myf5 doctor --help' for usage.\n", auth.RedactFlagArg(a))
			exitFunc(1)
			return
		}
	}

	if explain {
		explainDoctorScenarios()
		return
	}

	fmt.Println("=== myf5 System Doctor & Security Audit ===")
	fmt.Printf("Timestamp: %s\n\n", time.Now().Format(time.RFC3339))

	if configure {
		if err := runDoctorCredentialSetup(os.Stdin, os.Stdout, profile, ""); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Credential setup failed: %v\n", err)
			exitFunc(1)
			return
		}
	}

	hasError := false

	// 1. Audit Credentials
	fmt.Println("1. Credential Security Audit:")
	creds, err := auth.ResolveCredentials(profile)
	if err != nil && !configure && !noPrompt && isTerminalFunc(int(os.Stdin.Fd())) {
		fmt.Printf("   [WARN] Credentials not found for profile %q.\n", profile)
		reader := bufio.NewReader(os.Stdin)
		targetPath, _ := auth.DefaultCredentialsPath()
		promptMsg := fmt.Sprintf("   Would you like to paste and save credentials to %s now? [Y/n]", targetPath)
		if ans, pErr := promptWithDefault(reader, os.Stdout, promptMsg, "y"); pErr == nil &&
			(strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes")) {
			if setupErr := runDoctorCredentialSetup(os.Stdin, os.Stdout, profile, targetPath); setupErr != nil {
				fmt.Fprintf(os.Stderr, "   [FAIL] Credential setup failed: %v\n", setupErr)
			} else {
				creds, err = auth.ResolveCredentials(profile)
			}
		}
	}

	if err != nil {
		fmt.Printf("   [FAIL] Credentials: %v\n", err)
		hasError = true
	} else {
		defer creds.Zero()
		fmt.Printf("   [PASS] Found Client ID:     %s\n", creds.ClientID)
		fmt.Println("   [PASS] Found Client Secret: [REDACTED] (Zero CLI Exposure)")
		if ihCreds, ihErr := auth.ResolveCredentialsForService(profile, "ihealth"); ihErr == nil {
			defer ihCreds.Zero()
			if ihCreds.ClientID != creds.ClientID {
				fmt.Printf("   [PASS] Found iHealth ID:    %s (dedicated iHealth credentials)\n", ihCreds.ClientID)
			} else {
				fmt.Println("   [INFO] iHealth Credentials: Using default pair (run 'myf5 doctor --configure' to add dedicated iHealth credentials per K000130498)")
			}
		}
	}

	if credPath, pErr := auth.DefaultCredentialsPath(); pErr == nil {
		if _, statErr := os.Stat(credPath); statErr == nil {
			status, warn, secErr := auth.InspectCredentialFileSecurity(credPath)
			if secErr != nil {
				fmt.Printf("   [FAIL] File Permissions:    %s — %v\n", credPath, secErr)
				hasError = true
			} else if warn != "" {
				fmt.Printf("   [WARN] File Permissions:    %s (%s) — %s\n", credPath, status, warn)
			} else {
				fmt.Printf("   [PASS] File Permissions:    %s (%s)\n", credPath, status)
			}
		}
	}

	// 2. Outbound Proxy Configuration
	fmt.Println("\n2. Outbound Proxy Configuration:")
	activeProxy := client.GetGlobalProxy()
	if activeProxy == nil {
		activeProxy = client.ResolveEnvProxy()
	}
	if activeProxy != nil {
		fmt.Printf("   [INFO] Active Egress Proxy:  %s\n", client.RedactProxyURL(activeProxy.String()))
		noProxy := os.Getenv("NO_PROXY")
		if noProxy == "" {
			noProxy = os.Getenv("no_proxy")
		}
		if noProxy != "" {
			fmt.Printf("   [INFO] Active NO_PROXY:      %s\n", noProxy)
		}
	} else {
		fmt.Println("   [INFO] Active Egress Proxy:  Direct (none configured)")
	}

	// 3. DNS & Egress Reachability
	endpoints := []struct {
		name string
		fqdn string
		port int
	}{
		{"F5 Identity (Auth0)", "idp.identity.f5.com", 443},
		{"F5 Identity (Okta)", "identity.account.f5.com", 443},
		{"MyF5 Downloads API", "api.software.downloads.f5.com", 443},
		{"MyF5 Support API", "support.apis.f5.com", 443},
		{"iHealth Primary API", "ihealth-api.f5.com", 443},
		{"iHealth Upload API", "ihealth2-api.f5.com", 443},
		{"Callhome Service", "callhome.f5.com", 443},
		{"F5 Cloud Gateway", "api.f5.com", 443},
	}

	fmt.Println("\n3. Network Egress & DNS Connectivity Audit (TCP 443):")
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			fmt.Fprintln(os.Stderr, "\n[CANCELLED] Doctor audit aborted by user.")
			exitFunc(130)
			return
		}

		target := net.JoinHostPort(ep.fqdn, strconv.Itoa(ep.port))
		dialCtx, dialCancel := context.WithTimeout(ctx, 4*time.Second)
		conn, dialErr := client.DialProxy(dialCtx, "tcp", target, nil)
		dialCancel()

		viaMsg := ""
		if activeProxy != nil && !client.ShouldBypassProxy(target, os.Getenv("NO_PROXY")) && !client.ShouldBypassProxy(target, os.Getenv("no_proxy")) {
			viaMsg = " (via proxy)"
		}

		if dialErr != nil {
			fmt.Printf("   [FAIL] %-25s (%s%s): %v\n", ep.name, ep.fqdn, viaMsg, dialErr)
			hasError = true
		} else {
			conn.Close()
			fmt.Printf("   [PASS] %-25s (%s%s): Reachable\n", ep.name, ep.fqdn, viaMsg)
		}
	}

	// 4 & 5. Authentication and live endpoint diagnostics.
	//
	// Reachability alone proved nothing about whether the APIs actually work:
	// a completed TCP handshake says the host is up, not that it will route a
	// path or honour a token. These probes exercise the real request paths.
	if runAPIDiagnostics(ctx, profile) {
		hasError = true
	}

	fmt.Println("\nDoctor audit complete.")
	if hasError {
		exitFunc(1)
	}
}
