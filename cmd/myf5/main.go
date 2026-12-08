package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"myf5-cli/pkg/auth"
	"myf5-cli/pkg/bigip"
	"myf5-cli/pkg/cases"
	"myf5-cli/pkg/client"
	"myf5-cli/pkg/downloads"
	"myf5-cli/pkg/ihealth"
	"myf5-cli/pkg/logger"
	"myf5-cli/pkg/progress"

	"golang.org/x/term"
)

// Version is the CLI release version, overridden during release builds via -ldflags "-X main.Version=<tag>".
var Version = "1.2.0"

const (
	proxySetNote   = "Note: this only affects the current myf5 process (for example, an interactive session). For other commands, set MYF5_PROXY or pass --proxy <url> each time."
	proxyClearNote = "Note: this only affects the current myf5 process. To stop using a proxy for other commands, unset MYF5_PROXY and don't pass --proxy."
)

func versionString() string {
	return fmt.Sprintf("myf5-cli version %s (Go %s / %s-%s)", Version, strings.TrimPrefix(runtime.Version(), "go"), runtime.GOOS, runtime.GOARCH)
}

var (
	shutdownWatchdogTimeout = 10 * time.Second
	forceExitFunc           = os.Exit
	signalNotifyContext     = func(parent context.Context) (context.Context, context.CancelFunc) {
		return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	}
	executeSubcommandFunc = executeSubcommand
)

func main() {
	runMain(os.Args)
}

func runMain(rawArgs []string) {
	var argsToInspect []string
	if len(rawArgs) > 1 {
		argsToInspect = rawArgs[1:]
	}

	// Enforce Zero-Secret CLI Policy
	if err := auth.CheckNoCLISecrets(argsToInspect); err != nil {
		fmt.Fprintf(os.Stderr, "\n[SECURITY ERROR] %s\n\n", err.Error())
		exitFunc(2)
		return
	}

	// Extract global --proxy flag if present
	cleanArgs, proxyFlag := extractProxyFlag(argsToInspect)
	if proxyFlag != "" {
		if err := client.SetGlobalProxy(proxyFlag); err != nil {
			fmt.Fprintf(os.Stderr, "\n[ERROR] Invalid proxy URL: %v\n\n", err)
			exitFunc(1)
			return
		}
	}

	isInteractive := (len(cleanArgs) < 1 && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))) ||
		(len(cleanArgs) == 1 && (cleanArgs[0] == "interactive" || cleanArgs[0] == "shell" || cleanArgs[0] == "repl" || cleanArgs[0] == "i"))

	if isInteractive {
		startInteractive()
		return
	}

	if len(cleanArgs) < 1 {
		printUsage()
		exitFunc(1)
		return
	}

	// Set up graceful SIGINT / SIGTERM context for one-shot command execution
	ctx, stop := signalNotifyContext(context.Background())
	defer stop()

	// Disarm the shutdown watchdog before stop() cancels ctx on normal return.
	done := make(chan struct{})
	defer close(done)

	// Handle cancellation: first signal cancels context gracefully, allowing deferred file
	// flushing and network connection teardown; second signal forces immediate exit.
	watchdogTimeout := shutdownWatchdogTimeout
	forceExit := forceExitFunc
	go func() {
		select {
		case <-done:
			return
		case <-ctx.Done():
		}
		select {
		case <-done:
			return
		default:
		}

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigChan)

		select {
		case <-done:
			return
		case <-sigChan:
			fmt.Fprintln(os.Stderr, "\n[FORCED] Aborted immediately by user.")
			forceExit(130)
		case <-time.After(watchdogTimeout):
			// Safety net: if cleanup takes longer than 10s, force exit
			fmt.Fprintln(os.Stderr, "\n[TIMEOUT] Graceful shutdown timed out; exiting.")
			forceExit(130)
		}
	}()

	subcommand := cleanArgs[0]
	args := cleanArgs[1:]

	logger.Get().Info("Invoking command %s", subcommand)
	executeSubcommandFunc(ctx, subcommand, args)
}

// extractProxyFlag extracts --proxy <url> or --proxy=<url> from an argument slice,
// returning the cleaned arguments and the extracted proxy URL (if any).
func extractProxyFlag(args []string) ([]string, string) {
	var proxyURL string
	var filtered []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--proxy" {
			if i+1 < len(args) {
				proxyURL = args[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--proxy=") {
			proxyURL = strings.TrimPrefix(arg, "--proxy=")
		} else {
			filtered = append(filtered, arg)
		}
	}
	return filtered, proxyURL
}

// executeSubcommand dispatches a subcommand and its arguments.
func executeSubcommand(ctx context.Context, subcommand string, args []string) {
	// If help is requested for a subcommand (e.g. `myf5 downloads --help`), print usage and exit 0
	if isSubcommandHelp(args) {
		printCommandHelp(subcommand)
		exitFunc(0)
		return
	}

	switch subcommand {
	case "downloads", "download":
		handleDownloads(ctx, args)
	case "cases", "case":
		handleCases(ctx, args)
	case "wizard":
		handleCases(ctx, append([]string{"wizard"}, args...))
	case "ihealth":
		handleIHealth(ctx, args)
	case "bigip", "bigiq", "appliance", "device":
		handleAppliance(ctx, subcommand, args)
	case "f5os":
		handleF5OS(ctx, args)
	case "ready", "info", "sysinfo", "system-info", "serial", "sn", "serialnumber", "qkview", "geoip":
		handleAppliance(ctx, "auto", append([]string{subcommand}, args...))
	case "push", "upload":
		handlePush(ctx, args)
	case "pull", "fetch":
		handlePull(ctx, args)
	case "proxy":
		handleProxyCommand(args)
	case "doctor":
		handleDoctor(ctx, args)
	case "interactive", "shell", "repl", "i":
		startInteractive()
	case "version", "--version", "-v":
		fmt.Println(versionString())
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command '%s'. Run 'myf5 help' for usage.\n", subcommand)
		exitFunc(1)
	}
}

// isHelpFlag reports whether an argument asks for usage.
func isHelpFlag(a string) bool {
	return a == "--help" || a == "-h" || a == "help"
}

// isSubcommandHelp reports whether args consists of a single help request flag.
func isSubcommandHelp(args []string) bool {
	return len(args) == 1 && isHelpFlag(args[0])
}

// normalizeHelpArgs converts a trailing help flag into an empty argument list
// for commands that print usage when called with no arguments.
func normalizeHelpArgs(subcommand string, args []string) []string {
	if len(args) != 1 || !isHelpFlag(args[0]) {
		return args
	}
	switch subcommand {
	case "doctor", "interactive", "shell", "repl", "i", "wizard", "proxy":
		return args
	default:
		return nil
	}
}

// printCommandHelp dispatches to the corresponding command's usage documentation.
func printCommandHelp(subcommand string) {
	switch subcommand {
	case "downloads", "download":
		printDownloadsUsage()
	case "cases", "case", "wizard":
		printCasesUsage()
	case "ihealth":
		printIHealthUsage()
	case "bigip", "geoip":
		printApplianceUsage("BIG-IP")
	case "bigiq":
		printApplianceUsage("BIG-IQ")
	case "f5os":
		printF5OSUsage()
	case "push":
		printPushUsage()
	case "pull", "fetch":
		printPullUsage()
	case "proxy":
		printProxyUsage()
	case "doctor":
		printDoctorUsage()
	case "interactive", "shell", "repl", "i":
		printInteractiveUsage()
	default:
		printUsage()
	}
}

func printInteractiveUsage() {
	fmt.Println(`myf5 interactive - Launch Interactive REPL Shell

USAGE:
    myf5 interactive
    myf5 shell
    myf5 repl
    myf5 i

FEATURES:
    - Tab autocompletion for commands, subcommands, and flags
    - Command history and line navigation
    - Safe execution without exiting your shell on errors`)
}

func printCasesUsage() {
	fmt.Println(`myf5 cases - View & Manage Support Cases

USAGE:
    myf5 cases list [--all] [--json]
    myf5 cases get <case-number> [--json]
    myf5 cases comment <case-number> [note] (interactive buffer if note omitted)
    myf5 cases create [flags]
    myf5 cases wizard                       (guided interactive case creator)
    myf5 cases metadata

Run 'myf5 cases create --help' for details on creating support cases.`)
}

func printIHealthUsage() {
	fmt.Println(`myf5 ihealth - Diagnostics & QKView Management

USAGE:
    myf5 ihealth list [--json]
    myf5 ihealth upload <file.qkview> [case-number] [description]`)
}

func printApplianceUsage(targetKind string) {
	cmdName := "bigip"
	if strings.EqualFold(targetKind, "BIG-IQ") {
		cmdName = "bigiq"
		fmt.Printf(`myf5 %s - Manage BIG-IQ Appliance

USAGE:
    myf5 %s ready <host>
    myf5 %s info <host | file.qkview> [--json]
    myf5 %s serial <host | file.qkview> [--json]
    myf5 %s qkview <host> [--dest <path>] [--keep-remote] [--method auto|icontrol|scp]
    myf5 %s push <host> <file> [--dest <path>] [--method auto|icontrol|scp]
    myf5 %s download <host> <remote-file> [-o <dest>] [--method auto|icontrol|scp]

OPTIONS:
    --user <username>       Appliance username (default: admin)
    --port <port>           Port override (default: 443 for REST, 22 for SCP)
    -i <key-path>           SSH private key file
    --known-hosts <path>    OpenSSH known_hosts file for strict host-key verification
    --ca-cert <path>        PEM CA certificate bundle (or BIGIQ_CA_CERT)
    --tls-pin <sha256>      Exact leaf cert SHA-256 fingerprint (or BIGIQ_TLS_PIN)
    --strict-tls            Enforce strict TLS verification (disable self-signed skip)
    --cert <cert-path>      TLS client certificate for mTLS
    --cert-key <key-path>   TLS client private key
    --method <method>       Transfer method: auto, icontrol, or scp
    --keep-remote           Keep generated QKView file on appliance after download
    --json                  Output machine-readable JSON
`, cmdName, cmdName, cmdName, cmdName, cmdName, cmdName, cmdName)
	} else {
		fmt.Printf(`myf5 %s - Manage BIG-IP TMOS Appliance

USAGE:
    myf5 %s ready <host>
    myf5 %s info <host | file.qkview> [--json]
    myf5 %s serial <host | file.qkview> [--json]
    myf5 %s qkview <host> [--ha-peers] [--dest <path>] [--keep-remote] [--method auto|icontrol|scp]
    myf5 %s push <host> <file> [--ha-peers] [--dest <path>] [--apply-geoip] [--method auto|icontrol|scp]
    myf5 %s download <host> <remote-file> [-o <dest>] [--method auto|icontrol|scp]
    myf5 %s geoip <host> <zip-path> [--keep-extracted] [--method auto|icontrol|scp] [--json]

OPTIONS:
    --ha-peers              Auto HA peer detection: also collect a QKView from,
                            or stage the pushed file on, every detected HA peer.
                            Detection is read-only -- this never triggers a
                            failover or changes any device's active/standby role.
    --user <username>       Appliance username (default: admin)
    --port <port>           Port override (default: 443 for REST, 22 for SCP)
    -i <key-path>           SSH private key file
    --known-hosts <path>    OpenSSH known_hosts file for strict host-key verification
    --ca-cert <path>        PEM CA certificate bundle (or BIGIP_CA_CERT)
    --tls-pin <sha256>      Exact leaf cert SHA-256 fingerprint (or BIGIP_TLS_PIN)
    --strict-tls            Enforce strict TLS verification (disable self-signed skip)
    --cert <cert-path>      TLS client certificate for mTLS
    --cert-key <key-path>   TLS client private key
    --method <method>       Transfer method: auto, icontrol, or scp
    --apply-geoip           Post-upload: automatically extract and apply GeoIP RPMs to TMM
    --keep-extracted        Retain extracted GeoIP files on appliance (default: cleaned up)
    --keep-remote           Keep generated QKView file on appliance after download
    --json                  Output machine-readable JSON
`, cmdName, cmdName, cmdName, cmdName, cmdName, cmdName, cmdName, cmdName)
	}
}

func printPushUsage() {
	fmt.Println(`myf5 push - Transfer Files to BIG-IP / BIG-IQ (automatic REST/SCP fallback)

USAGE:
    myf5 push <host> <file> [options]

OPTIONS:
    --ha-peers              Also stage the file on every detected HA peer.
                            Peer detection is read-only; this never triggers a
                            failover or changes any device's active/standby role.
    --target <type>         Target appliance type: auto, bigip, or bigiq (default: auto)
    --dest <path>           Remote destination directory (default: /shared/images)
    --apply-geoip           Post-upload: automatically extract and apply GeoIP RPMs to TMM (BIG-IP only)
    --keep-extracted        Retain extracted GeoIP files on appliance (default: cleaned up)
    --method <method>       auto, icontrol, or scp (default: auto)
    --user <username>       Appliance user (default: admin)
    --port <port>           Port override
    -i <key-path>           SSH private key path
    --known-hosts <path>    OpenSSH known_hosts file for strict host-key verification
    --ca-cert <path>        PEM CA certificate bundle (or BIGIP_CA_CERT / BIGIQ_CA_CERT)
    --tls-pin <sha256>      Exact leaf cert SHA-256 fingerprint (or BIGIP_TLS_PIN / BIGIQ_TLS_PIN)
    --strict-tls            Enforce strict TLS verification (disable self-signed skip)
    --cert <cert-path>      TLS client certificate
    --cert-key <key-path>   TLS client private key`)
}

func printPullUsage() {
	fmt.Println(`myf5 pull - Retrieve Files from BIG-IP / BIG-IQ (automatic REST/SCP fallback)

USAGE:
    myf5 pull <host> <remote-file> [options]

OPTIONS:
    -o <path>               Local output destination (default: OS Downloads directory)
    --target <type>         Target appliance type: auto, bigip, or bigiq (default: auto)
    --method <method>       auto, icontrol, or scp (default: auto)
    --user <username>       Appliance user (default: admin)
    --port <port>           Port override
    -i <key-path>           SSH private key path
    --known-hosts <path>    OpenSSH known_hosts file for strict host-key verification
    --ca-cert <path>        PEM CA certificate bundle (or BIGIP_CA_CERT / BIGIQ_CA_CERT)
    --tls-pin <sha256>      Exact leaf cert SHA-256 fingerprint (or BIGIP_TLS_PIN / BIGIQ_TLS_PIN)
    --strict-tls            Enforce strict TLS verification (disable self-signed skip)
    --cert <cert-path>      TLS client certificate
    --cert-key <key-path>   TLS client private key`)
}

func printProxyUsage() {
	fmt.Println(`myf5 proxy - Manage HTTP/HTTPS/SOCKS5 Egress Proxy

USAGE:
    myf5 proxy show            Display active egress proxy
    myf5 proxy set <url>       Set global proxy (http://, https://, socks5://)
    myf5 proxy clear           Clear active global proxy
    myf5 --proxy <url> <cmd>   Use proxy for a single command invocation

SUPPORTED SCHEMES:
    http://user:pass@host:port     HTTP CONNECT proxy
    https://user:pass@host:port    HTTPS CONNECT proxy
    socks5://user:pass@host:port   SOCKS5 proxy (RFC 1928 / RFC 1929)
    socks5h://...                  SOCKS5 proxy with remote DNS resolution

ENVIRONMENT VARIABLES:
    MYF5_PROXY, F5_PROXY, HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, NO_PROXY`)
}

func handleProxyCommand(args []string) {
	if len(args) == 0 || args[0] == "show" || args[0] == "status" {
		p := client.GetGlobalProxy()
		if p == nil {
			p = client.ResolveEnvProxy()
		}
		if p == nil {
			fmt.Println("No proxy configured. Outbound connections connect directly.")
		} else {
			fmt.Printf("Active proxy: %s\n", client.RedactProxyURL(p.String()))
		}
		return
	}
	if isHelpFlag(args[0]) {
		printProxyUsage()
		return
	}
	if args[0] == "clear" || args[0] == "unset" || args[0] == "off" {
		client.ClearGlobalProxy()
		fmt.Println("Global proxy cleared. Outbound connections will connect directly (unless environment proxy is active).")
		fmt.Println(proxyClearNote)
		return
	}
	if args[0] == "set" && len(args) > 1 {
		if err := client.SetGlobalProxy(args[1]); err != nil {
			fmt.Fprintf(os.Stderr, "Error setting proxy: %v\n", err)
			exitFunc(1)
			return
		}
		fmt.Printf("Global proxy set to %s\n", client.RedactProxyURL(args[1]))
		fmt.Println(proxySetNote)
		return
	}
	if err := client.SetGlobalProxy(args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "Error setting proxy: %v\n", err)
		exitFunc(1)
		return
	}
	fmt.Printf("Global proxy set to %s\n", client.RedactProxyURL(args[0]))
	fmt.Println(proxySetNote)
}

func printUsage() {
	fmt.Printf(`myf5-cli - High-Performance F5 Cloud & Appliance Automation CLI (v%s)

IMPORTANT NOTICE:
    This tool is NOT an officially supported F5 product or service.
    For issues, bugs, or questions, please file an issue at:
    https://github.com/f5devcentral/myf5-cli/issues

USAGE:
    myf5 [options] <command> [subcommand] [arguments...]

COMMANDS:
    downloads    Browse MyF5 catalog and stream multi-GB software images
    cases        View and manage MyF5 support cases (wizard available)
    wizard       Launch interactive guided support case creation wizard
    ihealth      Upload and inspect QKView diagnostic bundles on iHealth
    bigip        Manage BIG-IP TMOS appliances (ready check, info, serial, QKView generation, push, download)
    bigiq        Manage BIG-IQ appliances (ready check, info, serial, QKView generation, push, download)
    f5os         Manage F5OS appliances — rSeries & VELOS (ready, info, serial, qkview, push, pull, ls)
    push         Push software downloads or files to BIG-IP / BIG-IQ (auto HA peer detection)
    pull         Download files from BIG-IP / BIG-IQ (REST/SCP fallback)
    geoip        Apply GeoIP database package to BIG-IP appliance (alias: bigip geoip)
    proxy        View or configure HTTP/HTTPS/SOCKS5 egress proxy
    doctor       Verify API credentials, DNS, and network firewall egress
    interactive  Interactive REPL shell with tab completion (alias: shell, repl)
    version      Print application version

GLOBAL OPTIONS:
    --proxy <url>        Route outbound traffic via HTTP, HTTPS, or SOCKS5 proxy
                         (e.g., http://proxy:8080, socks5://127.0.0.1:1080)
    --profile <name>     Credentials profile (default: "default")

ZERO-SECRET SECURITY POLICY:
    CLI arguments for secrets (--password, --client-secret) are strictly rejected.
    Store credentials in environment variables or ~/.f5api_credentials (or [profile]).
    For appliance commands without BIGIP_PASSWORD / BIGIQ_PASSWORD, interactive masked prompt is used.

Run 'myf5 <command> --help' for details on specific commands.
`, Version)
}

// checkErr terminates the process with 130 if the context was cancelled (Ctrl-C), or 1 on normal errors with remediation.
func checkErr(ctx context.Context, err error, prefix string) {
	if err == nil {
		return
	}
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
		exitFunc(130)
	}
	printDetailedError(prefix, err)
	exitFunc(1)
}

func printDetailedError(prefix string, err error) {
	if prefix != "" {
		fmt.Fprintf(os.Stderr, "\n[ERROR] %s: %v\n", prefix, err)
		logger.Get().Error("%s: %v", prefix, err)
	} else {
		fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", err)
		logger.Get().Error("%v", err)
	}
	if rem := suggestRemediation(err); rem != "" {
		fmt.Fprintf(os.Stderr, "\nREMEDIATION:\n%s\n", rem)
	}
}

func suggestRemediation(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()

	if strings.Contains(msg, "unencrypted HTTP is forbidden") {
		return "  • Appliance management strictly requires HTTPS.\n  • Use https://<host> or pass the bare hostname/IP (e.g. 'myf5 bigip ready 10.1.1.4')."
	}
	if strings.Contains(msg, "Appliance Mode") || strings.Contains(msg, "/mgmt/tm/util/bash") {
		return "  • The TMOS bash utility is restricted or disabled on this appliance.\n  • Use native SCP ('--method scp') to transfer files directly without invoking bash."
	}
	if strings.Contains(msg, "401") || strings.Contains(msg, "Unauthorized") || strings.Contains(msg, "invalid_client") || strings.Contains(msg, "credentials") {
		return "  • Run 'myf5 doctor' to verify your cloud credentials and network connectivity.\n  • Check ~/.f5api_credentials permissions (chmod 600 ~/.f5api_credentials).\n  • For BIG-IP/BIG-IQ, verify username/password or set BIGIP_PASSWORD / BIGIP_SSH_KEY."
	}
	if strings.Contains(msg, "429") || strings.Contains(msg, "Too Many Requests") {
		return "  • MyF5 APIs enforce a rate limit of approximately 10 requests per minute.\n  • Wait 60 seconds before retrying your command."
	}
	if strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused") ||
		strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out") ||
		strings.Contains(msg, "did not properly respond") ||
		strings.Contains(msg, "no such host") || strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "i/o timeout") {
		return "  • Verify hostname DNS resolution and that port 443 (HTTPS) or 22 (SSH) is reachable.\n  • Check security group and firewall egress rules.\n  • Run 'myf5 doctor' to test network egress."
	}
	if strings.Contains(msg, "traversal") || strings.Contains(msg, "outside destination") {
		return "  • The specified target path contains illegal directory traversal characters.\n  • Provide a valid path located within the target directory."
	}
	return ""
}

// ----------------------------------------------------------------------------
// Downloads Command
// ----------------------------------------------------------------------------

func handleDownloads(ctx context.Context, args []string) {
	if len(args) == 0 {
		printDownloadsUsage()
		exitFunc(1)
	}

	action := args[0]
	actionArgs := args[1:]

	outputVal := ""
	profileVal := "default"
	pushHost := ""
	pushMethod := "auto"
	pushDest := ""
	pushUser := ""
	pushPort := 0
	pushKey := ""
	pushKnownHosts := ""
	pushTarget := "BIG-IP"
	pushCert := ""
	pushCertKey := ""
	pushCACert := ""
	pushTLSPin := ""
	pushStrictTLS := false
	pushApplyGeoIP := false
	pushKeepExtracted := false
	var remaining []string

	for i := 0; i < len(actionArgs); i++ {
		arg := actionArgs[i]
		if arg == "-o" || arg == "--output" {
			if i+1 < len(actionArgs) {
				outputVal = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "-o=") {
			outputVal = strings.TrimPrefix(arg, "-o=")
		} else if strings.HasPrefix(arg, "--output=") {
			outputVal = strings.TrimPrefix(arg, "--output=")
		} else if arg == "--profile" {
			if i+1 < len(actionArgs) {
				profileVal = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--profile=") {
			profileVal = strings.TrimPrefix(arg, "--profile=")
		} else if arg == "--push" || arg == "--push-to" {
			if i+1 < len(actionArgs) {
				pushHost = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--push=") {
			pushHost = strings.TrimPrefix(arg, "--push=")
		} else if strings.HasPrefix(arg, "--push-to=") {
			pushHost = strings.TrimPrefix(arg, "--push-to=")
		} else if arg == "--push-method" {
			if i+1 < len(actionArgs) {
				pushMethod = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--push-method=") {
			pushMethod = strings.TrimPrefix(arg, "--push-method=")
		} else if arg == "--push-dest" {
			if i+1 < len(actionArgs) {
				pushDest = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--push-dest=") {
			pushDest = strings.TrimPrefix(arg, "--push-dest=")
		} else if arg == "--push-user" {
			if i+1 < len(actionArgs) {
				pushUser = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--push-user=") {
			pushUser = strings.TrimPrefix(arg, "--push-user=")
		} else if arg == "--push-port" {
			if i+1 < len(actionArgs) {
				if p, err := strconv.Atoi(actionArgs[i+1]); err == nil {
					pushPort = p
				}
				i++
			}
		} else if strings.HasPrefix(arg, "--push-port=") {
			if p, err := strconv.Atoi(strings.TrimPrefix(arg, "--push-port=")); err == nil {
				pushPort = p
			}
		} else if arg == "--push-key" {
			if i+1 < len(actionArgs) {
				pushKey = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--push-key=") {
			pushKey = strings.TrimPrefix(arg, "--push-key=")
		} else if arg == "--push-known-hosts" {
			pushKnownHosts = requireFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--push-known-hosts=") {
			pushKnownHosts = strings.TrimPrefix(arg, "--push-known-hosts=")
			if pushKnownHosts == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --push-known-hosts requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--push-target" {
			if i+1 < len(actionArgs) {
				pushTarget = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--push-target=") {
			pushTarget = strings.TrimPrefix(arg, "--push-target=")
		} else if arg == "--push-cert" {
			if i+1 < len(actionArgs) {
				pushCert = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--push-cert=") {
			pushCert = strings.TrimPrefix(arg, "--push-cert=")
		} else if arg == "--push-cert-key" || arg == "--push-key-file" {
			if i+1 < len(actionArgs) {
				pushCertKey = actionArgs[i+1]
				i++
			}
		} else if strings.HasPrefix(arg, "--push-cert-key=") {
			pushCertKey = strings.TrimPrefix(arg, "--push-cert-key=")
		} else if strings.HasPrefix(arg, "--push-key-file=") {
			pushCertKey = strings.TrimPrefix(arg, "--push-key-file=")
		} else if arg == "--push-ca-cert" {
			pushCACert = requireNonEmptyFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--push-ca-cert=") {
			pushCACert = strings.TrimPrefix(arg, "--push-ca-cert=")
			if pushCACert == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --push-ca-cert requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--push-tls-pin" {
			pushTLSPin = requireNonEmptyFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--push-tls-pin=") {
			pushTLSPin = strings.TrimPrefix(arg, "--push-tls-pin=")
			if pushTLSPin == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --push-tls-pin requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--push-strict-tls" {
			pushStrictTLS = true
		} else if arg == "--apply-geoip" || arg == "--push-apply-geoip" {
			pushApplyGeoIP = true
		} else if arg == "--keep-extracted" || arg == "--push-keep-extracted" {
			pushKeepExtracted = true
		} else {
			remaining = append(remaining, arg)
		}
	}

	if pushKnownHosts != "" {
		cleanKH, err := bigip.ValidateCredentialFilePath(pushKnownHosts, "SSH known_hosts")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		pushKnownHosts = cleanKH
	}
	pushCACert, pushTLSPin = validateTLSFlags(pushCACert, pushTLSPin)

	// Helper to get authenticated client
	getDownloadsClient := func() *downloads.Client {
		creds, err := auth.ResolveCredentials(profileVal)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		defer creds.Zero()
		token, err := auth.AuthenticateWithSecretBytes(ctx, nil, "", "", creds.ClientID, creds.SecretBytes, "myf5_scope")
		checkErr(ctx, err, "Authentication failed")
		return downloads.NewClientWithKey(token, "", creds.APIKey)
	}

	switch action {
	case "families", "products", "list-products", "list-families":
		client := getDownloadsClient()
		defer client.Zero()
		meta, err := client.GetMetadata(ctx)
		checkErr(ctx, err, "Failed to load product families")
		fmt.Println("Available Product Families:")
		for i, fam := range meta.Data.ProductFamilies {
			if fam.DisplayName != "" {
				fmt.Printf("  %2d) %-25s (%s)\n", i+1, fam.Name, fam.DisplayName)
			} else {
				fmt.Printf("  %2d) %s\n", i+1, fam.Name)
			}
		}

	case "lines", "list-lines":
		if len(remaining) < 1 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 downloads lines <product-family>")
			exitFunc(1)
		}
		targetFamily := remaining[0]
		client := getDownloadsClient()
		defer client.Zero()
		meta, err := client.GetMetadata(ctx)
		checkErr(ctx, err, "Failed to load product lines")
		for _, fam := range meta.Data.ProductFamilies {
			if strings.EqualFold(fam.Name, targetFamily) {
				fmt.Printf("Product Lines for '%s':\n", fam.GetTitle())
				for i, line := range fam.ProductLines {
					if line.DisplayName != "" {
						fmt.Printf("  %2d) %-25s (%s)\n", i+1, line.Name, line.DisplayName)
					} else {
						fmt.Printf("  %2d) %s\n", i+1, line.Name)
					}
				}
				return
			}
		}
		fmt.Fprintf(os.Stderr, "Product family '%s' not found.\n", targetFamily)
		exitFunc(1)

	case "versions", "list-versions":
		if len(remaining) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 downloads versions <product-family> <product-line>")
			exitFunc(1)
		}
		client := getDownloadsClient()
		defer client.Zero()
		resp, err := client.GetProductVersions(ctx, remaining[0], remaining[1])
		checkErr(ctx, err, "Failed to load versions")
		versions := resp.GetVersions()
		fmt.Printf("Versions for %s / %s (%d found):\n", remaining[0], remaining[1], len(versions))
		for _, v := range versions {
			fmt.Printf("  - Version: %-12s (Released: %s)\n", v.Name, v.ReleaseDate)
			for _, c := range v.Containers {
				fmt.Printf("      Container: %s (%d files)\n", c.Name, len(c.Files))
			}
		}

	case "containers", "list-containers":
		if len(remaining) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 downloads containers <product-family> <product-line> [version]")
			exitFunc(1)
		}
		client := getDownloadsClient()
		defer client.Zero()
		resp, err := client.GetProductVersions(ctx, remaining[0], remaining[1])
		checkErr(ctx, err, "Failed to load containers")
		targetVer := ""
		if len(remaining) >= 3 {
			targetVer = remaining[2]
		}

		for _, v := range resp.GetVersions() {
			if targetVer != "" && !strings.EqualFold(v.Name, targetVer) {
				continue
			}
			fmt.Printf("\n=== Version %s (Released: %s, %d containers) ===\n", v.Name, v.ReleaseDate, len(v.Containers))
			for _, c := range v.Containers {
				typeTag := ""
				if c.Type != "" {
					typeTag = fmt.Sprintf("[%s] ", c.Type)
				}
				desc := ""
				if c.Description != "" && c.Description != c.Name {
					desc = fmt.Sprintf(" - %s", c.Description)
				}
				fmt.Printf("  - %-36s %s[%s] (%d files)%s\n", c.Name, typeTag, c.GetCategory(), len(c.Files), desc)
			}
		}

	case "files", "list-files":
		if len(remaining) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 downloads files <product-family> <product-line> [version] [container]")
			exitFunc(1)
		}
		client := getDownloadsClient()
		defer client.Zero()
		resp, err := client.GetProductVersions(ctx, remaining[0], remaining[1])
		checkErr(ctx, err, "Failed to load files")
		targetVer := ""
		if len(remaining) >= 3 {
			targetVer = remaining[2]
		}
		targetCont := ""
		if len(remaining) >= 4 {
			targetCont = remaining[3]
		}

		for _, v := range resp.GetVersions() {
			if targetVer != "" && !strings.EqualFold(v.Name, targetVer) {
				continue
			}
			fmt.Printf("\n=== Version %s (Released: %s) ===\n", v.Name, v.ReleaseDate)
			for _, c := range v.Containers {
				if targetCont != "" && !strings.EqualFold(c.Name, targetCont) && !strings.Contains(strings.ToLower(c.Name), strings.ToLower(targetCont)) {
					continue
				}
				typeTag := ""
				if c.Type != "" {
					typeTag = fmt.Sprintf("[%s] ", c.Type)
				}
				fmt.Printf("  Container: %s %s[%s] (%d files)\n", c.Name, typeTag, c.GetCategory(), len(c.Files))
				for _, f := range c.Files {
					desc := ""
					if f.Description != "" {
						desc = fmt.Sprintf(" - %s", f.Description)
					}
					fmt.Printf("    * %-55s  %10s%s\n", f.Name, downloads.FormatBytes(f.FileSize), desc)
				}
			}
		}

	case "get", "download":
		if len(remaining) < 5 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 downloads get <family> <line> <version> <container> <file> [-o output.iso]")
			exitFunc(1)
		}
		family, line, ver, cont, fileName := remaining[0], remaining[1], remaining[2], remaining[3], remaining[4]
		outPath := outputVal
		if outPath == "" {
			outPath = filepath.Join(getDefaultDownloadsDir(), filepath.Base(fileName))
		} else {
			if strings.HasSuffix(outPath, "/") || strings.HasSuffix(outPath, "\\") {
				outPath = filepath.Join(outPath, filepath.Base(fileName))
			} else if fi, err := os.Stat(outPath); err == nil && fi.IsDir() {
				outPath = filepath.Join(outPath, filepath.Base(fileName))
			}
		}

		client := getDownloadsClient()
		defer client.Zero()
		fmt.Printf("Fetching download links for %s...\n", fileName)
		linksResp, err := client.GetFileLinks(ctx, family, line, ver, cont, fileName, "english")
		checkErr(ctx, err, "Failed to retrieve download link")
		links := linksResp.GetLinks()
		if len(links) == 0 {
			fmt.Fprintf(os.Stderr, "No download links available for %s\n", fileName)
			exitFunc(1)
		}

		var expectedHash, hashAlgo string
		for _, h := range linksResp.GetAllHashes() {
			if strings.EqualFold(h.Algorithm, "sha256") || strings.EqualFold(h.Algorithm, "sha-256") {
				expectedHash = h.Value
				hashAlgo = "sha256"
				break
			}
		}

		link := links[0]
		fmt.Printf("Mirror Region: %s (link expires %s)\n", link.GetRegion(), link.FormattedExpires())
		fmt.Printf("Target File:   %s\n", outPath)
		if expectedHash != "" {
			fmt.Printf("Expected SHA:  %s\n", expectedHash)
		}

		bar := progress.NewBar(0, "Downloading")
		renderProgress := func(transferred, total int64, speed float64) {
			bar.Total = total
			bar.Update(transferred)
		}

		err = downloads.DownloadFile(ctx, link.Href, outPath, expectedHash, hashAlgo, renderProgress)
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				bar.Abort("Download cancelled by user.")
				fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
				exitFunc(130)
			}
			fmt.Fprintf(os.Stderr, "\n[DOWNLOAD FAILED] %v\n", err)
			exitFunc(1)
		}
		bar.Finish(fmt.Sprintf("Download verified and complete: %s", outPath))
		if pushHost != "" {
			fmt.Printf("\n--- Automatic Appliance Push Requested ---\n")
			executePushToApplianceWithTLS(ctx, pushHost, outPath, pushMethod, pushDest, pushUser, pushPort, pushKey, pushKnownHosts, pushTarget, pushCert, pushCertKey, pushStrictTLS, pushCACert, pushTLSPin, pushApplyGeoIP, pushKeepExtracted, false)
		}

	case "browse":
		client := getDownloadsClient()
		defer client.Zero()
		runInteractiveBrowser(ctx, client)

	default:
		printDownloadsUsage()
		exitFunc(1)
	}
}

func printDownloadsUsage() {
	fmt.Print(`myf5 downloads - Browse & Download Software Images

ACTIONS:
    browse                                      Interactive menu-driven image browser (categories & search)
    families                                    List all F5 product families (BIG-IP, NGINX, BIG-IQ)
    lines <family>                              List product lines for a family
    versions <family> <line>                    List releases, containers, and dates
    containers <family> <line> [version]        List categories/containers with type tags & categories
    files <family> <line> [version] [container] List downloadable files with sizes
    get <family> <line> <ver> <container> <file> [-o out.iso]  Download image with live progress & SHA256 check

OPTIONS:
    --profile <name>         Credentials profile (default: "default")
    -o, --output <path>      Destination file path
    --push <host>            Automatically push downloaded file to BIG-IP/BIG-IQ appliance
    --push-ca-cert <path>    PEM CA bundle for pushed appliance HTTPS verification
    --push-tls-pin <sha256>  Exact leaf cert SHA-256 fingerprint for pushed appliance
    --push-strict-tls        Enforce strict TLS verification when pushing to appliance
`)
}

// ----------------------------------------------------------------------------
// Interactive Console Browser
// ----------------------------------------------------------------------------

func runInteractiveBrowser(ctx context.Context, client *downloads.Client) {
	reader := bufio.NewReader(os.Stdin)
	fmt.Println("=== MyF5 Software Downloads Interactive Browser ===")
	meta, err := client.GetMetadata(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
			exitFunc(130)
		}
		fmt.Fprintf(os.Stderr, "Failed to load catalog: %v\n", err)
		exitFunc(1)
	}

familyLoop:
	for {
		famItems := make([]SelectItem, len(meta.Data.ProductFamilies))
		for i, f := range meta.Data.ProductFamilies {
			famItems[i] = SelectItem{
				ID:    f.Name,
				Title: f.GetTitle(),
				Value: f,
			}
		}
		selIdx, _, err := SelectMenu(SelectConfig{
			Title:       "Select a Product Family:",
			Items:       famItems,
			AllowFilter: true,
			AllowBack:   false,
			Prompt:      "Select Family (or 'q' to quit)",
			In:          os.Stdin,
			Out:         os.Stdout,
			Reader:      reader,
		})
		if err != nil {
			if errors.Is(err, ErrSelectQuit) || errors.Is(err, io.EOF) {
				return
			}
			if ctx.Err() != nil {
				fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
				exitFunc(130)
			}
			return
		}
		selectedFamily := meta.Data.ProductFamilies[selIdx]

	lineLoop:
		for {
			lineItems := make([]SelectItem, len(selectedFamily.ProductLines))
			for i, l := range selectedFamily.ProductLines {
				lineItems[i] = SelectItem{
					ID:    l.Name,
					Title: l.GetTitle(),
					Value: l,
				}
			}
			selIdx, _, err := SelectMenu(SelectConfig{
				Title:       fmt.Sprintf("Select a Product Line in %s:", selectedFamily.GetTitle()),
				Items:       lineItems,
				AllowFilter: true,
				AllowBack:   true,
				Prompt:      "Select Product Line (or 'b' for back, 'q' to quit)",
				In:          os.Stdin,
				Out:         os.Stdout,
				Reader:      reader,
			})
			if err != nil {
				if errors.Is(err, ErrSelectBack) {
					continue familyLoop
				}
				if errors.Is(err, ErrSelectQuit) || errors.Is(err, io.EOF) {
					return
				}
				if ctx.Err() != nil {
					fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
					exitFunc(130)
				}
				return
			}
			selectedLine := selectedFamily.ProductLines[selIdx]

			// Fetch versions
			fmt.Printf("\nFetching versions for %s...\n", selectedLine.Name)
			vResp, err := client.GetProductVersions(ctx, selectedFamily.Name, selectedLine.Name)
			if err != nil {
				if errors.Is(err, context.Canceled) || ctx.Err() != nil {
					fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
					exitFunc(130)
				}
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				continue lineLoop
			}
			versions := vResp.GetVersions()
			if len(versions) == 0 {
				fmt.Println("No versions found.")
				continue lineLoop
			}

		versionLoop:
			for {
				verItems := make([]SelectItem, len(versions))
				for i, v := range versions {
					desc := fmt.Sprintf("Released: %s, %d containers", v.ReleaseDate, len(v.Containers))
					verItems[i] = SelectItem{
						ID:          v.Name,
						Title:       v.Name,
						Description: desc,
						Value:       v,
					}
				}
				selIdx, _, err := SelectMenu(SelectConfig{
					Title:       fmt.Sprintf("Select Release Version in %s:", selectedLine.GetTitle()),
					Items:       verItems,
					AllowFilter: true,
					AllowBack:   true,
					Prompt:      "Select Version (or 'b' for back, 'q' to quit)",
					In:          os.Stdin,
					Out:         os.Stdout,
					Reader:      reader,
				})
				if err != nil {
					if errors.Is(err, ErrSelectBack) {
						continue lineLoop
					}
					if errors.Is(err, ErrSelectQuit) || errors.Is(err, io.EOF) {
						return
					}
					if ctx.Err() != nil {
						fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
						exitFunc(130)
					}
					return
				}
				selectedVersion := versions[selIdx]

			categoryLoop:
				for {
					// Group containers by category
					categorySections := []string{
						"Base Software & ISO Releases",
						"Virtual Edition (VE)",
						"F5OS Tenant Images",
						"Public Cloud Images",
						"Hotfixes & Patches",
						"Security Signatures & Attack Updates",
						"Tools, Telemetry & Diagnostics",
						"Historical Archives",
					}
					grouped := make(map[string][]downloads.Container)
					for _, c := range selectedVersion.Containers {
						cat := c.GetCategory()
						grouped[cat] = append(grouped[cat], c)
					}

					type catGroup struct {
						name       string
						containers []downloads.Container
						totalFiles int
					}
					var activeCats []catGroup
					for _, sec := range categorySections {
						conts := grouped[sec]
						if len(conts) == 0 {
							continue
						}
						totalFiles := 0
						for _, c := range conts {
							totalFiles += len(c.Files)
						}
						activeCats = append(activeCats, catGroup{
							name:       sec,
							containers: conts,
							totalFiles: totalFiles,
						})
					}

					// Also catch any unmapped categories if any
					var otherConts []downloads.Container
					for _, c := range selectedVersion.Containers {
						cat := c.GetCategory()
						matched := false
						for _, sec := range categorySections {
							if sec == cat {
								matched = true
								break
							}
						}
						if !matched {
							otherConts = append(otherConts, c)
						}
					}
					if len(otherConts) > 0 {
						totalFiles := 0
						for _, c := range otherConts {
							totalFiles += len(c.Files)
						}
						activeCats = append(activeCats, catGroup{
							name:       "Other",
							containers: otherConts,
							totalFiles: totalFiles,
						})
					}

					totalVersionFiles := 0
					for _, c := range selectedVersion.Containers {
						totalVersionFiles += len(c.Files)
					}

					var catItems []SelectItem
					for _, cat := range activeCats {
						containerPlural := "containers"
						if len(cat.containers) == 1 {
							containerPlural = "container"
						}
						catItems = append(catItems, SelectItem{
							ID:          cat.name,
							Title:       cat.name,
							Description: fmt.Sprintf("%d %s, %d files", len(cat.containers), containerPlural, cat.totalFiles),
							Value:       cat,
						})
					}
					if len(activeCats) > 1 {
						catItems = append(catItems, SelectItem{
							ID:          "all",
							Title:       "All Containers",
							Description: fmt.Sprintf("%d total files across all categories", totalVersionFiles),
							Value:       nil,
						})
					}

					_, chosenItem, err := SelectMenu(SelectConfig{
						Title:       fmt.Sprintf("=== %s / %s (Version %s) ===\nSelect a Category:", selectedFamily.Name, selectedLine.GetTitle(), selectedVersion.Name),
						Items:       catItems,
						AllowFilter: true,
						AllowBack:   true,
						Prompt:      "Select Category (or 'b' for back, 'q' to quit)",
						In:          os.Stdin,
						Out:         os.Stdout,
						Reader:      reader,
					})
					if err != nil {
						if errors.Is(err, ErrSelectBack) {
							continue versionLoop
						}
						if errors.Is(err, ErrSelectQuit) || errors.Is(err, io.EOF) {
							return
						}
						if ctx.Err() != nil {
							fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
							exitFunc(130)
						}
						return
					}

					var targetContainers []downloads.Container
					var categoryTitle string

					if chosenItem.ID == "all" {
						targetContainers = selectedVersion.Containers
						categoryTitle = fmt.Sprintf("All Containers (%d files)", totalVersionFiles)
					} else {
						chosenCat := chosenItem.Value.(catGroup)
						targetContainers = make([]downloads.Container, len(chosenCat.containers))
						copy(targetContainers, chosenCat.containers)
						categoryTitle = chosenCat.name

						// Sort containers within the category: base release first, then others descending
						sort.SliceStable(targetContainers, func(i, j int) bool {
							nameI := strings.ToLower(targetContainers[i].Name)
							nameJ := strings.ToLower(targetContainers[j].Name)
							baseName := strings.ToLower(selectedVersion.Name)
							isBaseI := nameI == baseName || nameI == baseName+"_virtual-edition" || nameI == baseName+"_tenant_f5os"
							isBaseJ := nameJ == baseName || nameJ == baseName+"_virtual-edition" || nameJ == baseName+"_tenant_f5os"
							if isBaseI && !isBaseJ {
								return true
							}
							if !isBaseI && isBaseJ {
								return false
							}
							return nameI > nameJ
						})
					}

				containerLoop:
					for {
						type fileRef struct {
							containerName string
							file          downloads.FileItem
						}
						var activeFiles []fileRef
						var containerHeader string

						// If there's only 1 container in the category, show files directly
						if len(targetContainers) == 1 {
							chosen := targetContainers[0]
							for _, f := range chosen.Files {
								activeFiles = append(activeFiles, fileRef{containerName: chosen.Name, file: f})
							}
							containerHeader = fmt.Sprintf("%s (%d files)", chosen.Name, len(chosen.Files))
						} else if chosenItem.ID == "all" {
							for _, c := range targetContainers {
								for _, f := range c.Files {
									activeFiles = append(activeFiles, fileRef{containerName: c.Name, file: f})
								}
							}
							containerHeader = categoryTitle
						} else {
							var contItems []SelectItem
							for _, c := range targetContainers {
								typeTag := ""
								if c.Type != "" {
									typeTag = fmt.Sprintf("[%s] ", c.Type)
								}
								desc := fmt.Sprintf("%s(%d files)", typeTag, len(c.Files))
								if c.Description != "" && c.Description != c.Name {
									desc += fmt.Sprintf(" - %s", c.Description)
								}
								contItems = append(contItems, SelectItem{
									ID:          c.Name,
									Title:       c.Name,
									Description: desc,
									Value:       c,
								})
							}
							contItems = append(contItems, SelectItem{
								ID:          "all",
								Title:       "All Containers in Category",
								Description: fmt.Sprintf("View all files in %s", categoryTitle),
								Value:       nil,
							})

							cIdx, cItem, err := SelectMenu(SelectConfig{
								Title:       fmt.Sprintf("=== %s / %s ===\nSelect a Container:", selectedVersion.Name, categoryTitle),
								Items:       contItems,
								AllowFilter: true,
								AllowBack:   true,
								Prompt:      "Select Container (or 'b' for back, 'q' to quit)",
								In:          os.Stdin,
								Out:         os.Stdout,
								Reader:      reader,
							})
							if err != nil {
								if errors.Is(err, ErrSelectBack) {
									continue categoryLoop
								}
								if errors.Is(err, ErrSelectQuit) || errors.Is(err, io.EOF) {
									return
								}
								if ctx.Err() != nil {
									fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
									exitFunc(130)
								}
								return
							}

							if cItem.ID == "all" {
								for _, c := range targetContainers {
									for _, f := range c.Files {
										activeFiles = append(activeFiles, fileRef{containerName: c.Name, file: f})
									}
								}
								containerHeader = fmt.Sprintf("%s - All (%d files)", categoryTitle, len(activeFiles))
							} else {
								chosen := targetContainers[cIdx]
								for _, f := range chosen.Files {
									activeFiles = append(activeFiles, fileRef{containerName: chosen.Name, file: f})
								}
								containerHeader = fmt.Sprintf("%s (%d files)", chosen.Name, len(chosen.Files))
							}
						}

						if len(activeFiles) == 0 {
							fmt.Println("No files found in selection.")
							if len(targetContainers) == 1 {
								continue categoryLoop
							}
							continue containerLoop
						}

						fileItems := make([]SelectItem, len(activeFiles))
						for i, item := range activeFiles {
							desc := downloads.FormatBytes(item.file.FileSize)
							if item.file.Description != "" {
								desc += fmt.Sprintf(" - %s", item.file.Description)
							}
							title := item.file.Name
							if len(targetContainers) > 1 && strings.Contains(containerHeader, "All") {
								title = fmt.Sprintf("[%s] %s", item.containerName, item.file.Name)
							}
							fileItems[i] = SelectItem{
								ID:          item.file.Name,
								Title:       title,
								Description: desc,
								Value:       item,
							}
						}

					fileLoop:
						for {
							fIdx, _, err := SelectMenu(SelectConfig{
								Title:       fmt.Sprintf("=== %s ===\nSelect a File to Download:", containerHeader),
								Items:       fileItems,
								AllowFilter: true,
								AllowBack:   true,
								Prompt:      "Select File (or 'b' for back, 'q' to quit)",
								In:          os.Stdin,
								Out:         os.Stdout,
								Reader:      reader,
							})
							if err != nil {
								if errors.Is(err, ErrSelectBack) {
									if len(targetContainers) == 1 {
										continue categoryLoop
									}
									continue containerLoop
								}
								if errors.Is(err, ErrSelectQuit) || errors.Is(err, io.EOF) {
									return
								}
								if ctx.Err() != nil {
									fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
									exitFunc(130)
								}
								return
							}

							selectedTarget := activeFiles[fIdx]

							// Fetch download links
							fmt.Printf("\nFetching signed CDN link for %s...\n", selectedTarget.file.Name)
							linkResp, err := client.GetFileLinks(ctx, selectedFamily.Name, selectedLine.Name, selectedVersion.Name, selectedTarget.containerName, selectedTarget.file.Name, "english")
							if err != nil {
								if errors.Is(err, context.Canceled) || ctx.Err() != nil {
									fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
									exitFunc(130)
								}
								fmt.Fprintf(os.Stderr, "Error: %v\n", err)
								continue fileLoop
							}
							links := linkResp.GetLinks()
							if len(links) == 0 {
								fmt.Println("No download link available.")
								continue fileLoop
							}

							link := links[0]
							fmt.Printf("Mirror URL (expires %s, Region: %s):\n%s\n\n", link.FormattedExpires(), link.GetRegion(), link.Href)
							targetPath := filepath.Join(getDefaultDownloadsDir(), filepath.Base(selectedTarget.file.Name))
							fmt.Printf("Download this file directly to %s? [y/N]: ", targetPath)
							confirmInput, err := reader.ReadString('\n')
							if err != nil {
								if ctx.Err() != nil {
									fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
									exitFunc(130)
								}
								return
							}
							if strings.ToLower(strings.TrimSpace(confirmInput)) == "y" {
								var expectedHash, hashAlgo string
								for _, h := range linkResp.GetAllHashes() {
									if strings.EqualFold(h.Algorithm, "sha256") || strings.EqualFold(h.Algorithm, "sha-256") {
										expectedHash = h.Value
										hashAlgo = "sha256"
										break
									}
								}
								bar := progress.NewBar(0, "Downloading")
								err := downloads.DownloadFile(ctx, link.Href, targetPath, expectedHash, hashAlgo, func(transferred, total int64, speed float64) {
									bar.Total = total
									bar.Update(transferred)
								})
								if err != nil {
									if errors.Is(err, context.Canceled) || ctx.Err() != nil {
										bar.Abort("Download cancelled by user.")
										fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
										exitFunc(130)
									}
									fmt.Fprintf(os.Stderr, "\n[ERROR] Download failed: %v\n", err)
								} else {
									bar.Finish(fmt.Sprintf("File saved successfully to %s", targetPath))
								}
							}
						}
					}
				}
			}
		}
	}
}

// getDefaultDownloadsDir returns the canonical OS downloads directory using platform standards.
func getDefaultDownloadsDir() string {
	return downloads.DefaultDownloadsDir()
}

// ----------------------------------------------------------------------------
// Cases Command
// ----------------------------------------------------------------------------

func handleCases(ctx context.Context, args []string) {
	if len(args) == 0 {
		printCasesUsage()
		exitFunc(1)
	}

	action := args[0]

	var client *cases.Client
	if action == "wizard" || action == "new" || (action == "create" && len(args) == 1) {
		creds, err := auth.ResolveCredentials("default")
		if err == nil {
			token, aErr := auth.AuthenticateWithSecretBytes(ctx, nil, "", "", creds.ClientID, creds.SecretBytes, "myf5_scope")
			if aErr == nil {
				client = cases.NewClientWithKey(token, "", creds.APIKey)
			}
			creds.Zero()
		}
	} else {
		creds, err := auth.ResolveCredentials("default")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		defer creds.Zero()
		token, err := auth.AuthenticateWithSecretBytes(ctx, nil, "", "", creds.ClientID, creds.SecretBytes, "myf5_scope")
		checkErr(ctx, err, "Authentication failed")
		client = cases.NewClientWithKey(token, "", creds.APIKey)
	}
	if client != nil {
		defer client.Zero()
	}

	switch action {
	case "wizard", "new":
		if err := RunCaseWizard(ctx, os.Stdin, os.Stdout, client); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
	case "list":
		// Closed cases are hidden by default because the open ones are what a
		// person normally wants. Without --all there was no way to see a closed
		// case at all, which looked identical to the tool failing to find it.
		showClosed := false
		outputJSON := false
		for _, a := range args[1:] {
			switch a {
			case "--all", "-a":
				showClosed = true
			case "--json":
				outputJSON = true
			default:
				fmt.Fprintf(os.Stderr, "Unknown flag %q\n\nUsage: myf5 cases list [--all] [--json]\n", auth.RedactFlagArg(a))
				exitFunc(1)
			}
		}
		resp, err := client.ListCases(ctx, showClosed)
		checkErr(ctx, err, "Failed to list cases")
		if outputJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(resp)
			break
		}
		if showClosed {
			fmt.Println("MyF5 Support Cases (open and closed):")
		} else {
			fmt.Println("MyF5 Support Cases (open only — use --all to include closed):")
		}
		for _, c := range resp.Data {
			// Priority values are long ("2 - Site At Risk"), so the column is
			// wider than the old 6-wide severity field it replaced.
			fmt.Printf("  Case #%-10s [%-20s] [%-18s] %s\n", c.CaseNumber, c.Status, c.Priority, c.Subject)
		}
		if len(resp.Data) == 0 {
			if showClosed {
				fmt.Println("  (no cases)")
			} else {
				fmt.Println("  (no open cases — closed ones are hidden; use --all)")
			}
		}
	case "metadata":
		outputJSON := false
		for _, a := range args[1:] {
			switch a {
			case "--json":
				outputJSON = true
			default:
				fmt.Fprintf(os.Stderr, "Unknown flag %q\n\nUsage: myf5 cases metadata [--json]\n", auth.RedactFlagArg(a))
				exitFunc(1)
			}
		}
		resp, err := client.GetMetadata(ctx)
		checkErr(ctx, err, "Failed to get metadata")
		if outputJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(resp)
			break
		}
		fmt.Printf("Case Metadata Schema retrieved (%d root keys).\n", len(resp.Data))
	case "comment":
		outputJSON := false
		var cArgs []string
		for _, a := range args[1:] {
			if a == "--json" {
				outputJSON = true
				continue
			}
			cArgs = append(cArgs, a)
		}
		if len(cArgs) < 1 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 cases comment <case-number> [note] [--json]")
			exitFunc(1)
		}
		caseNum := cArgs[0]
		var note string
		if len(cArgs) >= 2 {
			note = strings.Join(cArgs[1:], " ")
		} else {
			fmt.Printf("Enter comment notes for case %s:\n", caseNum)
			reader := bufio.NewReader(os.Stdin)
			var err error
			note, err = promptMultilineBuffer(reader, os.Stdout, fmt.Sprintf("Case %s Comment Notes", caseNum), "")
			if err != nil {
				if errors.Is(err, ErrWizardBack) {
					fmt.Println("Comment entry cancelled.")
					return
				}
				if errors.Is(err, context.Canceled) || ctx.Err() != nil {
					fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
					exitFunc(130)
				}
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				exitFunc(1)
			}
			note = strings.TrimSpace(note)
			if note == "" {
				fmt.Println("Empty comment. No comment was submitted.")
				return
			}

			// Safety confirmation
			fmt.Fprintln(os.Stdout, "\n--- Comment Preview ---")
			for _, l := range strings.Split(note, "\n") {
				fmt.Fprintf(os.Stdout, "  %s\n", l)
			}
			fmt.Fprintln(os.Stdout, "-----------------------")
			confirm, _ := promptWithDefault(reader, os.Stdout, fmt.Sprintf("Submit this comment to case %s? [y/N]", caseNum), "n")
			if !strings.EqualFold(confirm, "y") && !strings.EqualFold(confirm, "yes") {
				fmt.Println("Submission cancelled. No comment was submitted.")
				return
			}
		}
		resp, err := client.AddComment(ctx, caseNum, note)
		checkErr(ctx, err, "Failed to add comment")
		// The API carries an isError flag in the body, so a 2xx does not by
		// itself mean the comment landed. Discarding the response here would
		// report success for a server-side failure.
		if resp.IsError {
			msg := resp.Message
			if msg == "" {
				msg = "the API reported an error without a message"
			}
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to add comment: %s\n", msg)
			exitFunc(1)
		}
		if outputJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(resp)
			break
		}
		if resp.Data.CaseNumber != "" {
			fmt.Printf("Comment added to case %s (updated %s).\n", resp.Data.CaseNumber, resp.Data.UpdatedDate)
		} else {
			fmt.Println("Comment added successfully.")
		}
	case "get", "show", "detail":
		outputJSON := false
		var gArgs []string
		for _, a := range args[1:] {
			if a == "--json" {
				outputJSON = true
				continue
			}
			gArgs = append(gArgs, a)
		}
		if len(gArgs) < 1 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 cases get <case-number> [--json]")
			exitFunc(1)
		}
		detail, err := client.GetCase(ctx, gArgs[0])
		checkErr(ctx, err, "Failed to retrieve case")
		if outputJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(detail)
			break
		}
		printCaseDetail(detail)
	case "create":
		handleCaseCreate(ctx, client, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "Unknown cases action '%s'\n", action)
		exitFunc(1)
	}
}

func printCaseDetail(d *cases.CaseDetail) {
	fmt.Printf("Case %s - %s\n", d.CaseNumber, d.Subject)
	fmt.Printf("  Status     : %s\n", d.Status)
	fmt.Printf("  Priority   : %s\n", d.Priority)
	fmt.Printf("  Product    : %s %s\n", d.Product, d.Version)
	if d.ReasonForContact != "" {
		fmt.Printf("  Reason     : %s\n", d.ReasonForContact)
	}
	if d.SerialNumber != "" {
		fmt.Printf("  Serial     : %s\n", d.SerialNumber)
	}
	if d.HostName != "" {
		fmt.Printf("  Hostname   : %s\n", d.HostName)
	}
	if d.Account.AccountName != "" {
		fmt.Printf("  Account    : %s (%s)\n", d.Account.AccountName, d.Account.AccountID)
	}
	if n := d.CaseOwnerContact.DisplayName(); n != "" {
		fmt.Printf("  Owner      : %s <%s>\n", n, d.CaseOwnerContact.Email)
	}
	if n := d.AlternateContact.DisplayName(); n != "" {
		fmt.Printf("  Alternate  : %s <%s>\n", n, d.AlternateContact.Email)
	}
	if d.DateOpened != "" {
		fmt.Printf("  Opened     : %s\n", d.DateOpened)
	}
	for _, l := range d.Links {
		if l.Rel == "case-detail" {
			fmt.Printf("  Web        : %s\n", l.Href)
		}
	}
	if d.Description != "" {
		fmt.Println("\nDescription:")
		for _, line := range strings.Split(strings.TrimRight(d.Description, "\n"), "\n") {
			fmt.Printf("  %s\n", line)
		}
	}
	if n := len(d.Activity.EmailActivities); n > 0 {
		fmt.Printf("\nEmail thread (%d message(s), newest first):\n", n)
		for _, e := range d.Activity.EmailActivities {
			who := e.Contact.Name
			if who == "" {
				who = e.FromAddress
			}
			fmt.Printf("  [%s] %s\n", e.ActivityDate, who)
		}
	}
}

const caseCreateUsage = `Usage: myf5 cases create [flags]

Opens a MyF5 support case. To launch the guided step-by-step wizard instead,
run 'myf5 cases wizard' or 'myf5 cases create --wizard'.

All flags below are required by the API when not using the wizard:

  --family <s>        Product family, e.g. "BIG-IP"
  --product <s>       Product within the family, e.g. "BIG-IP LTM"
  --version <s>       Product version, e.g. "17.5.1"

  One entitlement identifier is required, and which one depends on the family:
  --serial <s>        Serial number, or the last 7 of a registration key.
                      Required for BIG-IP and other hardware families.
  --subscription <s>  Subscription number, e.g. "A-S00038458".
                      Required for NGINX and Aspen Mesh instead of --serial.
                      Either way the API verifies it and rejects anything it
                      does not recognise or that lacks active support.
  --subject <s>       One-line summary
  --description <s>   Full problem description
  --priority <s>      e.g. "4 - General Assistance", "1 - Site Down"
  --reason <s>        Reason for contact, e.g. "General Problem".
                      "Pre Sales" is available to F5 Systems Engineers; a
                      customer account cannot open a presales case.
  --email <s>         Case owner email
  --contact-method <s>  Preferred contact method (default "Email")
  --timezone <s>      e.g. "(GMT -5:00) US/Eastern - Eastern Standard Time"

Optional:
  --wizard                  Launch the interactive step-by-step wizard
  --hostname <s>            Affected hostname
  --customer-ticket <s>     Your own ticket reference
  --dry-run                 Print the payload and exit without creating

Valid values for --family, --product, --priority, --reason and --timezone
can be enumerated with 'myf5 cases metadata', inspected from an existing
case ('myf5 cases get <num>'), or selected interactively via 'myf5 cases wizard'.`

func handleCaseCreate(ctx context.Context, client *cases.Client, args []string) {
	if len(args) == 0 {
		if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
			fmt.Print("No case parameters specified. Launch interactive Support Case Wizard? [Y/n]: ")
			reader := bufio.NewReader(os.Stdin)
			ans, err := reader.ReadString('\n')
			if err == nil {
				ans = strings.TrimSpace(ans)
				if ans == "" || strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
					if err := RunCaseWizard(ctx, os.Stdin, os.Stdout, client); err != nil {
						fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
						exitFunc(1)
					}
					return
				}
			}
		}
		fmt.Println(caseCreateUsage)
		exitFunc(1)
	}

	payload := map[string]interface{}{}
	dryRun := false
	var fromAppliance string
	var fromTargetKind string

	flagToField := map[string]string{
		"--family":          "productFamily",
		"--product":         "product",
		"--version":         "version",
		"--serial":          "serialNumber",
		"--subscription":    "subscriptionId",
		"--subject":         "subject",
		"--description":     "description",
		"--priority":        "priority",
		"--reason":          "reasonForContact",
		"--email":           "caseOwnerEmail",
		"--contact-method":  "preferredContactMethod",
		"--timezone":        "timezone",
		"--hostname":        "hostName",
		"--customer-ticket": "customerTicketNumber",
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--from-appliance" || a == "--from-device" || a == "--from-bigiq" || a == "--from-bigip" {
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "Flag %s requires a value (host or IP)\n", a)
				exitFunc(1)
			}
			fromAppliance = args[i+1]
			fromTargetKind = "auto"
			if a == "--from-bigiq" {
				fromTargetKind = "BIG-IQ"
			} else if a == "--from-bigip" {
				fromTargetKind = "BIG-IP"
			}
			i++
			continue
		}
		if a == "--wizard" || a == "-w" {
			if err := RunCaseWizard(ctx, os.Stdin, os.Stdout, client); err != nil {
				fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
				exitFunc(1)
			}
			return
		}
		if a == "--dry-run" {
			dryRun = true
			continue
		}
		if a == "-h" || a == "--help" {
			fmt.Println(caseCreateUsage)
			return
		}
		field, known := flagToField[a]
		if !known {
			fmt.Fprintf(os.Stderr, "Unknown flag %q\n\n%s\n", auth.RedactFlagArg(a), caseCreateUsage)
			exitFunc(1)
		}
		if i+1 >= len(args) {
			fmt.Fprintf(os.Stderr, "Flag %s requires a value\n", a)
			exitFunc(1)
		}
		payload[field] = args[i+1]
		i++
	}

	// The API rejects a missing contact method, but it has one sane default.
	if _, ok := payload["preferredContactMethod"]; !ok {
		payload["preferredContactMethod"] = "Email"
	}

	if fromAppliance != "" {
		spinner := progress.NewSpinner(fmt.Sprintf("Inspecting appliance %s...", fromAppliance))
		spinner.Start()

		creds := resolveApplianceCreds(fromAppliance, fromTargetKind, "", "", "", "", false)
		sysInfo := getSystemInfoTarget(ctx, fromAppliance, creds.TargetKind, creds.User, 0, creds.Identity, "auto", creds.Cert, creds.Key)
		if sysInfo != nil {
			sysInfo.PopulateCaseAttributes()
			spinner.Success(fmt.Sprintf("Autodetected %s %s (Serial: %s)", sysInfo.ApplianceKind(), sysInfo.Version, sysInfo.PreferredSerialNumber()))
			for k, v := range sysInfo.CaseAttributes {
				if _, exists := payload[k]; !exists && v != "" {
					payload[k] = v
				}
			}
		} else {
			spinner.Fail("Failed to extract appliance info")
			exitFunc(1)
		}
	}

	// Warn if BIG-IP TMOS or hardware platform is EOL or approaching EOL
	family, _ := payload["productFamily"].(string)
	ver, _ := payload["version"].(string)
	prod, _ := payload["product"].(string)
	if strings.EqualFold(family, "BIG-IP") || strings.Contains(strings.ToUpper(prod), "BIG-IP") {
		lc := bigip.EvaluateLifecycle(ver, prod, time.Now())
		for _, w := range lc.Warnings {
			fmt.Fprintf(os.Stderr, "[WARNING] %s\n", w)
		}
		if lc.Software.Recommendation != "" && lc.Software.Warning != "" {
			fmt.Fprintf(os.Stderr, "          Software Rec: %s\n", lc.Software.Recommendation)
		}
	}

	if dryRun {
		out, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] failed to render payload: %v\n", err)
			exitFunc(1)
		}
		fmt.Println("Dry run — the following payload would be POSTed:")
		fmt.Println(string(out))
		required := cases.RequiredCreateFields()
		// The entitlement identifier depends on the product family: BIG-IP is
		// verified by serial number, NGINX and Aspen Mesh by subscription.
		family, _ := payload["productFamily"].(string)
		required = append(required, cases.EntitlementFieldFor(family))

		var missing []string
		for _, f := range required {
			if v, ok := payload[f].(string); !ok || strings.TrimSpace(v) == "" {
				missing = append(missing, f)
			}
		}
		if len(missing) > 0 {
			// Reuse the real error so a dry run explains a missing entitlement
			// identifier exactly as a live attempt would. Printing a bare field
			// list here sent people to look for a serial number without saying
			// that the web UI opens such cases without one.
			fmt.Printf("\nIncomplete: %v\n", &cases.ErrMissingCreateFields{Missing: missing})
			exitFunc(1)
		}
		fmt.Println("\nAll required fields present.")
		return
	}

	resp, err := client.CreateCase(ctx, payload)
	if err != nil {
		var missingErr *cases.ErrMissingCreateFields
		if errors.As(err, &missingErr) {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n\n%s\n", err, caseCreateUsage)
			exitFunc(1)
		}
		checkErr(ctx, err, "Failed to create case")
	}
	if resp.IsError {
		msg := resp.Message
		if msg == "" {
			msg = "the API reported an error without a message"
		}
		fmt.Fprintf(os.Stderr, "[ERROR] Failed to create case: %s\n", msg)
		exitFunc(1)
	}
	if resp.Data.CaseNumber != "" {
		fmt.Printf("Case %s created.\n", resp.Data.CaseNumber)
	} else {
		fmt.Println("Case created, but the API returned no case number.")
	}
}

// ----------------------------------------------------------------------------
// iHealth Command
// ----------------------------------------------------------------------------

func handleIHealth(ctx context.Context, args []string) {
	if len(args) == 0 {
		printIHealthUsage()
		exitFunc(1)
	}

	action := args[0]

	// iHealth needs an OAuth client granted the "ihealth" scope, which is
	// usually a different client from the general MyF5 one.
	creds, err := auth.ResolveCredentialsForService("default", "ihealth")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
		exitFunc(1)
	}
	defer creds.Zero()
	token, err := auth.AuthenticateWithSecretBytes(ctx, nil, "", "", creds.ClientID, creds.SecretBytes, "ihealth")
	checkErr(ctx, err, "Authentication failed")
	client := ihealth.NewClient(token, "")
	defer client.Zero()

	switch action {
	case "list":
		outputJSON := false
		for _, a := range args[1:] {
			switch a {
			case "--json":
				outputJSON = true
			default:
				fmt.Fprintf(os.Stderr, "Unknown flag %q\n\nUsage: myf5 ihealth list [--json]\n", auth.RedactFlagArg(a))
				exitFunc(1)
			}
		}
		summaries, err := client.ListQKViews(ctx)
		checkErr(ctx, err, "Failed to list iHealth QKViews")
		if outputJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(summaries)
			break
		}
		if len(summaries) == 0 {
			fmt.Println("No QKViews found.")
			break
		}
		fmt.Println("iHealth QKViews:")
		for _, q := range summaries {
			fmt.Printf("  ID: %-12s Status: %-10s File: %s\n", q.ID, q.Status, q.FileName)
			if q.Hostname != "" {
				fmt.Printf("    Host: %s\n", q.Hostname)
			}
			if q.UploadDate != "" {
				fmt.Printf("    Uploaded: %s", q.UploadDate)
				if q.FileSize > 0 {
					fmt.Printf("  (%.1f MB)", float64(q.FileSize)/(1024*1024))
				}
				fmt.Println()
			}
			if q.CaseNumber != "" {
				fmt.Printf("    Case: %s\n", q.CaseNumber)
			}
			if q.GUIURL != "" {
				fmt.Printf("    %s\n", q.GUIURL)
			}
		}
	case "upload":
		outputJSON := false
		var uArgs []string
		for _, a := range args[1:] {
			if a == "--json" {
				outputJSON = true
				continue
			}
			uArgs = append(uArgs, a)
		}
		if len(uArgs) < 1 {
			fmt.Fprintln(os.Stderr, "Usage: myf5 ihealth upload <file.qkview> [case-number] [description] [--json]")
			exitFunc(1)
		}
		filePath := uArgs[0]
		caseNum := ""
		if len(uArgs) >= 2 {
			caseNum = uArgs[1]
		}
		desc := ""
		if len(uArgs) >= 3 {
			desc = uArgs[2]
		}
		fileStat, err := os.Stat(filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Cannot access file %s: %v\n", filePath, err)
			exitFunc(1)
		}
		var totalSize int64
		if fileStat != nil {
			totalSize = fileStat.Size()
		}
		bar := progress.NewBar(totalSize, "Uploading")
		resp, err := client.UploadQKViewWithProgress(ctx, filePath, caseNum, desc, func(transferred, total int64) {
			bar.Update(transferred)
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				bar.Abort("Upload cancelled by user.")
				fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
				exitFunc(130)
			}
			fmt.Fprintf(os.Stderr, "\nUpload failed: %v\n", err)
			exitFunc(1)
		}
		bar.Finish(fmt.Sprintf("QKView uploaded. iHealth ID: %s (Status: %s)", resp.ID, resp.Status))
		if outputJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(resp)
			break
		}
		if resp.ID != "" {
			fmt.Printf("    https://ihealth.f5.com/qkview-analyzer/qv/%s\n", resp.ID)
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown ihealth action '%s'\n", action)
		exitFunc(1)
	}
}

// ----------------------------------------------------------------------------
type ApplianceCreds struct {
	User       string
	Password   string
	Cert       string
	Key        string
	CACert     string
	TLSPin     string
	Identity   string
	KnownHosts string
	TargetKind string
}

func validateTLSFlags(caCertPath, tlsPin string) (string, string) {
	caCert := strings.TrimSpace(caCertPath)
	if caCert != "" {
		cleanCA, err := bigip.ValidateCredentialFilePath(caCert, "CA certificate")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		caCert = cleanCA
	}
	pin := strings.TrimSpace(tlsPin)
	if pin != "" {
		_, canonPin, err := bigip.NormalizeTLSPin(pin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		pin = canonPin
	}
	return caCert, pin
}

func requireFlagValue(args []string, i int, flagName string) string {
	if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
		fmt.Fprintf(os.Stderr, "[ERROR] Flag %s requires a value\n", flagName)
		exitFunc(1)
	}
	return args[i+1]
}

func requireNonEmptyFlagValue(args []string, i int, flagName string) string {
	val := requireFlagValue(args, i, flagName)
	if strings.TrimSpace(val) == "" {
		fmt.Fprintf(os.Stderr, "[ERROR] Flag %s requires a value\n", flagName)
		exitFunc(1)
	}
	return val
}

func rejectSecretFlag(flagName string) {
	fmt.Fprintf(os.Stderr, "[SECURITY ERROR] Passing passwords or secrets via command-line flags (%s) is prohibited because CLI arguments are exposed in the OS process table. Use environment variables or the interactive prompt.\n", auth.RedactFlagArg(flagName))
	exitFunc(1)
}

// tier2SecretFlags are the appliance-subcommand flags that carry a secret
// value. They are rejected in addition to auth.ForbiddenSecretFlags, which is
// enforced globally before dispatch.
var tier2SecretFlags = []string{"--password", "--pass", "-P", "--token", "--secret", "--ssh-passphrase"}

// isSecretFlag reports whether arg is a Tier 2 secret flag, in either the
// bare (`--pass`) or inline (`--pass=value`) form. Matching the inline form
// here keeps it from falling through to an unknown-flag handler, which would
// echo the secret to stderr.
func isSecretFlag(arg string) bool {
	for _, f := range tier2SecretFlags {
		if arg == f || strings.HasPrefix(arg, f+"=") {
			return true
		}
	}
	return false
}

func resolveApplianceCreds(host, targetKind, flagUser, flagCert, flagKey, flagIdentity string, isSCP bool) ApplianceCreds {
	return resolveApplianceCredsWithTLS(host, targetKind, flagUser, flagCert, flagKey, flagIdentity, "", "", "", isSCP)
}

func resolveApplianceCredsWithKnownHosts(host, targetKind, flagUser, flagCert, flagKey, flagIdentity, flagKnownHosts string, isSCP bool) ApplianceCreds {
	return resolveApplianceCredsWithTLS(host, targetKind, flagUser, flagCert, flagKey, flagIdentity, flagKnownHosts, "", "", isSCP)
}

func resolveApplianceCredsWithTLS(host, targetKind, flagUser, flagCert, flagKey, flagIdentity, flagKnownHosts, flagCACert, flagTLSPin string, isSCP bool) ApplianceCreds {
	isLocalFile := false
	if fi, err := os.Stat(host); err == nil && fi.Mode().IsRegular() {
		isLocalFile = true
	}
	if !isLocalFile {
		if _, _, _, _, err := bigip.ParseAndValidateApplianceHost(host, 443); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
	}

	cleanEnvHost := func(raw string) string {
		if raw == "" {
			return ""
		}
		if _, h, _, _, err := bigip.ParseAndValidateApplianceHost(raw, 443); err == nil && h != "" {
			return h
		}
		return strings.TrimSpace(raw)
	}

	envBigipHost := cleanEnvHost(os.Getenv("BIGIP_HOST"))
	envBigiqHost := cleanEnvHost(os.Getenv("BIGIQ_HOST"))
	cleanHost := cleanEnvHost(host)

	bigipAllowed := (envBigipHost == "" || strings.EqualFold(cleanHost, envBigipHost))
	bigiqAllowed := (envBigiqHost == "" || strings.EqualFold(cleanHost, envBigiqHost))

	var prefixes []string
	if envBigiqHost != "" && strings.EqualFold(cleanHost, envBigiqHost) {
		prefixes = append(prefixes, "BIGIQ")
		targetKind = "BIG-IQ"
		if bigipAllowed {
			prefixes = append(prefixes, "BIGIP")
		}
	} else if envBigipHost != "" && strings.EqualFold(cleanHost, envBigipHost) {
		prefixes = append(prefixes, "BIGIP")
		targetKind = "BIG-IP"
		if bigiqAllowed {
			prefixes = append(prefixes, "BIGIQ")
		}
	} else if strings.EqualFold(targetKind, "BIG-IQ") || strings.EqualFold(targetKind, "bigiq") || strings.EqualFold(targetKind, "big-iq") {
		if bigiqAllowed {
			prefixes = append(prefixes, "BIGIQ")
		}
		if bigipAllowed {
			prefixes = append(prefixes, "BIGIP")
		}
	} else {
		if bigipAllowed {
			prefixes = append(prefixes, "BIGIP")
		}
		if bigiqAllowed {
			prefixes = append(prefixes, "BIGIQ")
		}
	}

	if targetKind == "" || strings.EqualFold(targetKind, "auto") {
		if len(prefixes) > 0 && prefixes[0] == "BIGIQ" {
			targetKind = "BIG-IQ"
		} else if len(prefixes) > 0 && prefixes[0] == "BIGIP" {
			targetKind = "BIG-IP"
		} else {
			targetKind = "auto"
		}
	} else if strings.EqualFold(targetKind, "bigiq") || strings.EqualFold(targetKind, "big-iq") {
		targetKind = "BIG-IQ"
	} else if strings.EqualFold(targetKind, "bigip") || strings.EqualFold(targetKind, "big-ip") {
		targetKind = "BIG-IP"
	}

	creds := ApplianceCreds{TargetKind: targetKind}

	getEnv := func(suffix string) string {
		for _, p := range prefixes {
			if v := os.Getenv(p + suffix); v != "" {
				return v
			}
		}
		return ""
	}

	// Username
	if flagUser != "" {
		creds.User = flagUser
	} else if u := getEnv("_USER"); u != "" {
		creds.User = u
	} else {
		if isSCP {
			creds.User = "root"
		} else {
			creds.User = "admin"
		}
	}
	if err := bigip.ValidateApplianceUsername(creds.User); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
		exitFunc(1)
	}

	// Password
	creds.Password = getEnv("_PASSWORD")
	if creds.Password != "" {
		if err := bigip.ValidateAppliancePassword(creds.Password); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\nHint: When exporting passwords containing special characters (such as !, $, `, \\, or \") in your shell, wrap the value in single quotes: export BIGIP_PASSWORD='...'\n", err)
			exitFunc(1)
		}
	}

	// Cert
	if flagCert != "" {
		creds.Cert = flagCert
	} else {
		creds.Cert = getEnv("_CERT")
	}
	if creds.Cert != "" {
		if _, err := bigip.ValidateCredentialFilePath(creds.Cert, "Client certificate"); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
	}

	// Key
	if flagKey != "" {
		creds.Key = flagKey
	} else {
		creds.Key = getEnv("_KEY")
	}
	if creds.Key != "" {
		if _, err := bigip.ValidateCredentialFilePath(creds.Key, "Client key"); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
	}

	// SSH Identity
	if flagIdentity != "" {
		creds.Identity = flagIdentity
	} else if i := getEnv("_SSH_KEY"); i != "" {
		creds.Identity = i
	} else if i := os.Getenv("SSH_KEY_PATH"); i != "" {
		creds.Identity = i
	}
	if creds.Identity != "" {
		if _, err := bigip.ValidateCredentialFilePath(creds.Identity, "SSH identity key"); err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
	}

	// SSH Known Hosts
	if flagKnownHosts != "" {
		creds.KnownHosts = flagKnownHosts
	} else if kh := getEnv("_KNOWN_HOSTS"); kh != "" {
		creds.KnownHosts = kh
	} else if kh := os.Getenv("MYF5_SSH_KNOWN_HOSTS"); kh != "" {
		creds.KnownHosts = kh
	}
	if creds.KnownHosts != "" {
		cleanKH, err := bigip.ValidateCredentialFilePath(creds.KnownHosts, "SSH known_hosts")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		creds.KnownHosts = cleanKH
	}

	// CA Certificate
	if strings.TrimSpace(flagCACert) != "" {
		creds.CACert = flagCACert
	} else {
		creds.CACert = getEnv("_CA_CERT")
	}

	// TLS Pin
	if strings.TrimSpace(flagTLSPin) != "" {
		creds.TLSPin = flagTLSPin
	} else {
		creds.TLSPin = getEnv("_TLS_PIN")
	}

	creds.CACert, creds.TLSPin = validateTLSFlags(creds.CACert, creds.TLSPin)

	return creds
}

// Appliance & Push Commands (BIG-IP, BIG-IQ)
// ----------------------------------------------------------------------------

func handleBIGIP(ctx context.Context, args []string) {
	handleAppliance(ctx, "BIG-IP", args)
}

func handleBIGIQ(ctx context.Context, args []string) {
	handleAppliance(ctx, "BIG-IQ", args)
}

func handlePush(ctx context.Context, args []string) {
	if len(args) < 2 {
		printPushUsage()
		exitFunc(1)
	}

	var positional []string
	user := ""
	port := 0
	method := "auto"
	destPath := ""
	keyPath := ""
	knownHostsPath := ""
	targetKind := "auto"
	certPath := ""
	certKeyPath := ""
	caCertPath := ""
	tlsPin := ""
	strictTLS := false
	applyGeoIP := false
	keepExtracted := false
	jsonOutput := false
	haPeers := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		} else if isSecretFlag(arg) {
			rejectSecretFlag(arg)
		} else if arg == "--ha-peers" || arg == "--ha" {
			haPeers = true
		} else if arg == "--user" || arg == "-u" {
			user = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--user=") {
			user = strings.TrimPrefix(arg, "--user=")
		} else if arg == "--port" || arg == "-p" {
			pStr := requireFlagValue(args, i, arg)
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
		} else if arg == "--method" || arg == "-m" {
			method = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--method=") {
			method = strings.TrimPrefix(arg, "--method=")
		} else if arg == "--dest" || arg == "-d" {
			destPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--dest=") {
			destPath = strings.TrimPrefix(arg, "--dest=")
		} else if arg == "--identity" || arg == "-i" {
			keyPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--identity=") {
			keyPath = strings.TrimPrefix(arg, "--identity=")
		} else if arg == "--known-hosts" {
			knownHostsPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--known-hosts=") {
			knownHostsPath = strings.TrimPrefix(arg, "--known-hosts=")
			if knownHostsPath == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --known-hosts requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--target" || arg == "-t" {
			targ := requireFlagValue(args, i, arg)
			if !strings.EqualFold(targ, "bigiq") && !strings.EqualFold(targ, "big-iq") && !strings.EqualFold(targ, "bigip") && !strings.EqualFold(targ, "big-ip") && !strings.EqualFold(targ, "auto") {
				fmt.Fprintf(os.Stderr, "[ERROR] Invalid target %q (must be 'bigip', 'bigiq', or 'auto')\n", targ)
				exitFunc(1)
			}
			targetKind = targ
			i++
		} else if strings.HasPrefix(arg, "--target=") {
			targ := strings.TrimPrefix(arg, "--target=")
			if !strings.EqualFold(targ, "bigiq") && !strings.EqualFold(targ, "big-iq") && !strings.EqualFold(targ, "bigip") && !strings.EqualFold(targ, "big-ip") && !strings.EqualFold(targ, "auto") {
				fmt.Fprintf(os.Stderr, "[ERROR] Invalid target %q (must be 'bigip', 'bigiq', or 'auto')\n", targ)
				exitFunc(1)
			}
			targetKind = targ
		} else if arg == "--cert" {
			certPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--cert=") {
			certPath = strings.TrimPrefix(arg, "--cert=")
		} else if arg == "--cert-key" || arg == "--key-file" {
			certKeyPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--cert-key=") {
			certKeyPath = strings.TrimPrefix(arg, "--cert-key=")
		} else if strings.HasPrefix(arg, "--key-file=") {
			certKeyPath = strings.TrimPrefix(arg, "--key-file=")
		} else if arg == "--apply-geoip" || arg == "--geoip" {
			applyGeoIP = true
		} else if arg == "--ca-cert" {
			caCertPath = requireNonEmptyFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--ca-cert=") {
			caCertPath = strings.TrimPrefix(arg, "--ca-cert=")
			if caCertPath == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --ca-cert requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--tls-pin" {
			tlsPin = requireNonEmptyFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--tls-pin=") {
			tlsPin = strings.TrimPrefix(arg, "--tls-pin=")
			if tlsPin == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --tls-pin requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--strict-tls" {
			strictTLS = true
		} else if arg == "--keep-extracted" || arg == "--no-cleanup" {
			keepExtracted = true
		} else if arg == "--json" {
			jsonOutput = true
		} else if strings.HasPrefix(arg, "-") {
			fmt.Fprintf(os.Stderr, "[ERROR] Unknown flag %q\n", auth.RedactFlagArg(arg))
			exitFunc(1)
		} else {
			positional = append(positional, arg)
		}
	}

	if knownHostsPath != "" {
		cleanKH, err := bigip.ValidateCredentialFilePath(knownHostsPath, "SSH known_hosts")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		knownHostsPath = cleanKH
	}
	caCertPath, tlsPin = validateTLSFlags(caCertPath, tlsPin)

	if len(positional) < 2 {
		printPushUsage()
		exitFunc(1)
	}
	if len(positional) > 2 {
		fmt.Fprintf(os.Stderr, "[ERROR] Unexpected extra argument(s): %s\n", strings.Join(positional[2:], " "))
		exitFunc(1)
	}

	host := positional[0]
	localFile := positional[1]

	creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp" || method == "ssh")

	// Auto HA peer detection (read-only). With --ha-peers the image is staged on
	// every member of the device group; no upgrade or failover is ever triggered.
	targets := detectHATargets(ctx, host, creds.TargetKind, creds.User, creds.Password, nil, creds.Cert, creds.Key, port, haPeers, jsonOutput, strictTLS, creds.CACert, creds.TLSPin)
	for idx, tgt := range targets {
		if banner := describeHATarget(tgt, idx, len(targets)); banner != "" {
			fmt.Print(banner)
		}
		executePushToApplianceWithTLS(ctx, tgt.Host, localFile, method, destPath, creds.User, port, creds.Identity, creds.KnownHosts, creds.TargetKind, creds.Cert, creds.Key, strictTLS, creds.CACert, creds.TLSPin, applyGeoIP, keepExtracted, jsonOutput)
	}
	if len(targets) > 1 {
		fmt.Printf("\nStaged %s on %d HA group member(s). No upgrade or failover was performed.\n",
			filepath.Base(localFile), len(targets))
	}
}

func handlePull(ctx context.Context, args []string) {
	if len(args) < 2 {
		printPullUsage()
		exitFunc(1)
	}

	var positional []string
	user := ""
	port := 0
	method := "auto"
	localDest := ""
	keyPath := ""
	knownHostsPath := ""
	targetKind := "auto"
	certPath := ""
	certKeyPath := ""
	caCertPath := ""
	tlsPin := ""
	strictTLS := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		} else if isSecretFlag(arg) {
			rejectSecretFlag(arg)
		} else if arg == "--user" || arg == "-u" {
			user = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--user=") {
			user = strings.TrimPrefix(arg, "--user=")
		} else if arg == "--port" || arg == "-p" {
			pStr := requireFlagValue(args, i, arg)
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
		} else if arg == "--method" || arg == "-m" {
			method = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--method=") {
			method = strings.TrimPrefix(arg, "--method=")
		} else if arg == "--dest" || arg == "-d" || arg == "--output" || arg == "-o" {
			localDest = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--dest=") {
			localDest = strings.TrimPrefix(arg, "--dest=")
		} else if strings.HasPrefix(arg, "--output=") {
			localDest = strings.TrimPrefix(arg, "--output=")
		} else if arg == "--identity" || arg == "-i" {
			keyPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--identity=") {
			keyPath = strings.TrimPrefix(arg, "--identity=")
		} else if arg == "--known-hosts" {
			knownHostsPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--known-hosts=") {
			knownHostsPath = strings.TrimPrefix(arg, "--known-hosts=")
			if knownHostsPath == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --known-hosts requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--target" || arg == "-t" {
			targ := requireFlagValue(args, i, arg)
			if !strings.EqualFold(targ, "bigiq") && !strings.EqualFold(targ, "big-iq") && !strings.EqualFold(targ, "bigip") && !strings.EqualFold(targ, "big-ip") && !strings.EqualFold(targ, "auto") {
				fmt.Fprintf(os.Stderr, "[ERROR] Invalid target %q (must be 'bigip', 'bigiq', or 'auto')\n", targ)
				exitFunc(1)
			}
			targetKind = targ
			i++
		} else if strings.HasPrefix(arg, "--target=") {
			targ := strings.TrimPrefix(arg, "--target=")
			if !strings.EqualFold(targ, "bigiq") && !strings.EqualFold(targ, "big-iq") && !strings.EqualFold(targ, "bigip") && !strings.EqualFold(targ, "big-ip") && !strings.EqualFold(targ, "auto") {
				fmt.Fprintf(os.Stderr, "[ERROR] Invalid target %q (must be 'bigip', 'bigiq', or 'auto')\n", targ)
				exitFunc(1)
			}
			targetKind = targ
		} else if arg == "--cert" {
			certPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--cert=") {
			certPath = strings.TrimPrefix(arg, "--cert=")
		} else if arg == "--cert-key" || arg == "--key-file" {
			certKeyPath = requireFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--cert-key=") {
			certKeyPath = strings.TrimPrefix(arg, "--cert-key=")
		} else if strings.HasPrefix(arg, "--key-file=") {
			certKeyPath = strings.TrimPrefix(arg, "--key-file=")
		} else if arg == "--ca-cert" {
			caCertPath = requireNonEmptyFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--ca-cert=") {
			caCertPath = strings.TrimPrefix(arg, "--ca-cert=")
			if caCertPath == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --ca-cert requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--tls-pin" {
			tlsPin = requireNonEmptyFlagValue(args, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--tls-pin=") {
			tlsPin = strings.TrimPrefix(arg, "--tls-pin=")
			if tlsPin == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --tls-pin requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--strict-tls" {
			strictTLS = true
		} else if strings.HasPrefix(arg, "-") {
			fmt.Fprintf(os.Stderr, "[ERROR] Unknown flag %q\n", auth.RedactFlagArg(arg))
			exitFunc(1)
		} else {
			positional = append(positional, arg)
		}
	}

	if knownHostsPath != "" {
		cleanKH, err := bigip.ValidateCredentialFilePath(knownHostsPath, "SSH known_hosts")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		knownHostsPath = cleanKH
	}
	caCertPath, tlsPin = validateTLSFlags(caCertPath, tlsPin)

	if len(positional) < 2 {
		printPullUsage()
		exitFunc(1)
	}
	if len(positional) > 2 {
		fmt.Fprintf(os.Stderr, "[ERROR] Unexpected extra argument(s): %s\n", strings.Join(positional[2:], " "))
		exitFunc(1)
	}

	host := positional[0]
	remoteFile := positional[1]

	creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp" || method == "ssh")

	executeDownloadFromApplianceWithTLS(ctx, host, remoteFile, localDest, method, creds.User, port, creds.Identity, creds.KnownHosts, creds.TargetKind, creds.Cert, creds.Key, strictTLS, creds.CACert, creds.TLSPin)
}

func detectApplianceKind(ctx context.Context, host string, port int, user, pw string, pwBytes []byte, certPath, certKeyPath, fallbackKind string) string {
	return detectApplianceKindWithTLS(ctx, host, port, user, pw, pwBytes, certPath, certKeyPath, false, "", "", fallbackKind)
}

func detectApplianceKindWithTLS(ctx context.Context, host string, port int, user, pw string, pwBytes []byte, certPath, certKeyPath string, strictTLS bool, caCertPath, tlsPin, fallbackKind string) string {
	if pw != "" || len(pwBytes) > 0 || certPath != "" {
		detectCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		var detectPwBytes []byte
		if len(pwBytes) > 0 {
			detectPwBytes = make([]byte, len(pwBytes))
			copy(detectPwBytes, pwBytes)
		}
		c, err := bigip.NewClientWithOptions(bigip.ClientOptions{
			Host:           host,
			Port:           port,
			Username:       user,
			Password:       pw,
			PasswordBytes:  detectPwBytes,
			TargetType:     fallbackKind,
			SkipTLSVerify:  !strictTLS,
			CACertPath:     caCertPath,
			TLSPinSHA256:   tlsPin,
			ClientCertPath: certPath,
			ClientKeyPath:  certKeyPath,
			Timeout:        4 * time.Second,
		})
		if err == nil {
			defer c.Zero()
			if kind, kErr := c.CheckReadyWithKind(detectCtx); kErr == nil && kind != "" {
				return kind
			}
		}
	}
	if strings.EqualFold(fallbackKind, "BIG-IQ") || strings.EqualFold(fallbackKind, "bigiq") {
		return "BIG-IQ"
	}
	if strings.EqualFold(fallbackKind, "BIG-IP") || strings.EqualFold(fallbackKind, "bigip") {
		return "BIG-IP"
	}
	return "Appliance"
}

func handleAppliance(ctx context.Context, targetKind string, args []string) {
	cmdName := strings.ToLower(targetKind)
	switch cmdName {
	case "bigiq", "big-iq":
		targetKind = "BIG-IQ"
		cmdName = "bigiq"
	case "bigip", "big-ip":
		targetKind = "BIG-IP"
		cmdName = "bigip"
	default:
		targetKind = "auto"
		cmdName = "appliance"
	}

	if len(args) == 0 {
		printApplianceUsage(targetKind)
		exitFunc(1)
	}

	action := strings.ToLower(args[0])
	actionArgs := args[1:]

	var positional []string
	user := ""
	port := 0
	method := "auto"
	destPath := ""
	keyPath := ""
	knownHostsPath := ""
	certPath := ""
	certKeyPath := ""
	caCertPath := ""
	tlsPin := ""
	strictTLS := false
	keepRemote := false
	applyGeoIP := false
	keepExtracted := false
	jsonOutput := false
	haPeers := false

	for i := 0; i < len(actionArgs); i++ {
		arg := actionArgs[i]
		if arg == "--" {
			positional = append(positional, actionArgs[i+1:]...)
			break
		} else if isSecretFlag(arg) {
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
			if knownHostsPath == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --known-hosts requires a value\n")
				exitFunc(1)
			}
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
		} else if arg == "--ca-cert" {
			caCertPath = requireNonEmptyFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--ca-cert=") {
			caCertPath = strings.TrimPrefix(arg, "--ca-cert=")
			if caCertPath == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --ca-cert requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--tls-pin" {
			tlsPin = requireNonEmptyFlagValue(actionArgs, i, arg)
			i++
		} else if strings.HasPrefix(arg, "--tls-pin=") {
			tlsPin = strings.TrimPrefix(arg, "--tls-pin=")
			if tlsPin == "" {
				fmt.Fprintf(os.Stderr, "[ERROR] Flag --tls-pin requires a value\n")
				exitFunc(1)
			}
		} else if arg == "--strict-tls" {
			strictTLS = true
		} else if arg == "--keep-remote" || arg == "--no-delete" || arg == "--no-cleanup" {
			keepRemote = true
		} else if arg == "--ha-peers" || arg == "--ha" {
			haPeers = true
		} else if arg == "--apply-geoip" || arg == "--geoip" {
			applyGeoIP = true
		} else if arg == "--keep-extracted" {
			keepExtracted = true
		} else if arg == "--json" {
			jsonOutput = true
		} else if strings.HasPrefix(arg, "-") {
			fmt.Fprintf(os.Stderr, "[ERROR] Unknown flag %q\n", auth.RedactFlagArg(arg))
			exitFunc(1)
		} else {
			positional = append(positional, arg)
		}
	}

	if knownHostsPath != "" {
		cleanKH, err := bigip.ValidateCredentialFilePath(knownHostsPath, "SSH known_hosts")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			exitFunc(1)
		}
		knownHostsPath = cleanKH
	}
	caCertPath, tlsPin = validateTLSFlags(caCertPath, tlsPin)

	method = strings.ToLower(strings.TrimSpace(method))
	if method != "auto" && method != "icontrol" && method != "scp" && method != "ssh" {
		fmt.Fprintf(os.Stderr, "[ERROR] Invalid method %q. Valid methods: 'auto', 'icontrol', 'scp'\n", method)
		exitFunc(1)
	}
	if method == "ssh" {
		method = "scp"
	}

	switch action {
	case "ready":
		if len(positional) != 1 {
			fmt.Fprintf(os.Stderr, "Usage: myf5 %s ready <host> [--user <user>] [--port <port>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>]\n", cmdName)
			exitFunc(1)
		}
		host := positional[0]

		creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp")
		targetKind = creds.TargetKind

		pw := creds.Password
		if pw == "" && creds.Cert == "" && term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Printf("Enter %s password for %s@%s: ", targetKind, creds.User, host)
			bytePw, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err == nil {
				pw = strings.TrimRight(string(bytePw), "\r\n")
				// Zero raw password byte buffer immediately to scrub cleartext secret from memory
				auth.ZeroBytes(bytePw)
				if pw != "" {
					if err := bigip.ValidateAppliancePassword(pw); err != nil {
						fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
						exitFunc(1)
					}
				}
			}
		}
		if pw == "" && creds.Cert == "" {
			fmt.Fprintf(os.Stderr, "[ERROR] Password or client certificate required. Set BIGIP_PASSWORD / BIGIQ_PASSWORD / BIGIP_CERT or enter at prompt.\n")
			exitFunc(1)
		}

		var pwBytes []byte
		if pw != "" {
			pwBytes = []byte(pw)
		}
		client, err := bigip.NewClientWithOptions(bigip.ClientOptions{
			Host:           host,
			Port:           port,
			Username:       creds.User,
			Password:       pw,
			PasswordBytes:  pwBytes,
			TargetType:     targetKind,
			SkipTLSVerify:  !strictTLS,
			CACertPath:     creds.CACert,
			TLSPinSHA256:   creds.TLSPin,
			ClientCertPath: creds.Cert,
			ClientKeyPath:  creds.Key,
		})
		checkErr(ctx, err, "Failed to initialize appliance client")
		defer client.Zero()

		var kind string
		if client != nil {
			kind, err = client.CheckReadyWithKind(ctx)
		} else {
			// CheckReady fallback?
			kind = targetKind
		}

		checkErr(ctx, err, "Ready check failed")
		if kind != "" {
			targetKind = kind
			fmt.Printf("%s appliance at %s is READY (HTTP 200).\n", targetKind, host)
		} else {
			if targetKind == "auto" {
				targetKind = "Appliance"
			}
			// A device that answers but is not ready is a failed check, not a
			// successful one: CheckReadyWithKind reports that as ("", nil), so
			// without an explicit non-zero exit the command would report
			// NOT READY and still exit 0, and scripts gating on `myf5 ready`
			// would treat an unready appliance as ready.
			fmt.Printf("%s at %s is NOT READY.\n", targetKind, host)
			exitFunc(1)
		}

	case "info", "system-info", "sysinfo":
		if len(positional) != 1 {
			fmt.Fprintf(os.Stderr, "Usage: myf5 %s info <host | file.qkview> [--json] [--method auto|icontrol|ssh] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>]\n", cmdName)
			exitFunc(1)
		}
		target := positional[0]
		creds := resolveApplianceCredsWithTLS(target, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp")
		info := getSystemInfoTargetWithTLS(ctx, target, creds.TargetKind, creds.User, port, creds.Identity, creds.KnownHosts, method, creds.Cert, creds.Key, strictTLS, creds.CACert, creds.TLSPin)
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
			fmt.Fprintf(os.Stderr, "Usage: myf5 %s serial <host | file.qkview> [--json] [--method auto|icontrol|ssh] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>]\n", cmdName)
			exitFunc(1)
		}
		target := positional[0]
		creds := resolveApplianceCredsWithTLS(target, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp")
		info := getSystemInfoTargetWithTLS(ctx, target, creds.TargetKind, creds.User, port, creds.Identity, creds.KnownHosts, method, creds.Cert, creds.Key, strictTLS, creds.CACert, creds.TLSPin)
		sn := info.PreferredSerialNumber()
		if jsonOutput {
			res := map[string]string{
				"serialNumber":        sn,
				"chassisSerialNumber": info.ChassisSerialNumber,
				"registrationKey":     info.RegistrationKey,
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
				fmt.Fprintln(os.Stderr, "[WARNING] No serial number or registration key found.")
				exitFunc(1)
			}
		}
	case "push", "upload":
		if len(positional) != 2 {
			fmt.Fprintf(os.Stderr, "Usage: myf5 %s push <host> <file> [--method auto|icontrol|scp] [--dest <dest>] [--apply-geoip] [--keep-extracted] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>] [--json]\n", cmdName)
			exitFunc(1)
		}
		host := positional[0]
		localFile := positional[1]
		creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp")

		// Auto HA peer detection (read-only). With --ha-peers the same image is
		// staged on every member of the device group, so both nodes hold it
		// before any upgrade is performed by the operator.
		pushTargets := detectHATargets(ctx, host, creds.TargetKind, creds.User, creds.Password, nil, creds.Cert, creds.Key, port, haPeers, jsonOutput, strictTLS, creds.CACert, creds.TLSPin)
		for idx, tgt := range pushTargets {
			if banner := describeHATarget(tgt, idx, len(pushTargets)); banner != "" {
				fmt.Print(banner)
			}
			executePushToApplianceWithTLS(ctx, tgt.Host, localFile, method, destPath, creds.User, port, creds.Identity, creds.KnownHosts, creds.TargetKind, creds.Cert, creds.Key, strictTLS, creds.CACert, creds.TLSPin, applyGeoIP, keepExtracted, jsonOutput)
		}
		if len(pushTargets) > 1 {
			fmt.Printf("\nStaged %s on %d HA group member(s). No upgrade or failover was performed.\n",
				filepath.Base(localFile), len(pushTargets))
		}

	case "geoip":
		if len(positional) != 2 {
			fmt.Fprintf(os.Stderr, "Usage: myf5 %s geoip <host> <zip-path> [--method auto|icontrol|scp] [--dest <path>] [--keep-extracted] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>] [--json]\n", cmdName)
			exitFunc(1)
		}
		host := positional[0]
		zipTarget := positional[1]

		creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp")

		if creds.TargetKind == "auto" {
			if targetKind == "BIG-IQ" {
				fmt.Fprintf(os.Stderr, "[ERROR] GeoIP database updates are only supported on BIG-IP appliances.\n")
				exitFunc(1)
			}
		} else if strings.EqualFold(creds.TargetKind, "BIG-IQ") {
			fmt.Fprintf(os.Stderr, "[ERROR] GeoIP database updates are only supported on BIG-IP appliances.\n")
			exitFunc(1)
		}

		if fi, err := os.Stat(zipTarget); err == nil && !fi.IsDir() {
			// Local file: push it to appliance and apply
			executePushToApplianceWithTLS(ctx, host, zipTarget, method, destPath, creds.User, port, creds.Identity, creds.KnownHosts, creds.TargetKind, creds.Cert, creds.Key, strictTLS, creds.CACert, creds.TLSPin, true, keepExtracted, jsonOutput)
		} else {
			// Remote file on appliance: apply directly
			if err := bigip.ValidateRemoteAppliancePath(zipTarget); err != nil {
				fmt.Fprintf(os.Stderr, "[ERROR] Invalid remote zip path: %v\n", err)
				exitFunc(1)
			}

			pw := creds.Password
			if pw == "" && creds.Identity == "" && creds.Cert == "" {
				if !hasDefaultSSHAuth() && term.IsTerminal(int(os.Stdin.Fd())) {
					fmt.Printf("Enter %s password for %s@%s: ", creds.TargetKind, creds.User, host)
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

			var pwBytes []byte
			if pw != "" {
				pwBytes = []byte(pw)
			}

			detectedKind := detectApplianceKindWithTLS(ctx, host, port, creds.User, pw, pwBytes, creds.Cert, creds.Key, strictTLS, creds.CACert, creds.TLSPin, creds.TargetKind)
			if strings.EqualFold(detectedKind, "BIG-IQ") {
				auth.ZeroBytes(pwBytes)
				fmt.Fprintf(os.Stderr, "[ERROR] Autodetected BIG-IQ appliance on %s: GeoIP database updates are only supported on BIG-IP appliances.\n", host)
				exitFunc(1)
			}

			var spinner *progress.Spinner
			if !jsonOutput {
				spinner = progress.NewSpinner("Applying GeoIP updates on BIG-IP (extracting RPMs, updating data, loading tmsh)")
				spinner.Start()
			}

			geoOpts := bigip.GeoIPOptions{
				Port:           port,
				Username:       creds.User,
				Password:       pw,
				PasswordBytes:  pwBytes,
				IdentityFile:   creds.Identity,
				KnownHostsPath: creds.KnownHosts,
				StrictTLS:      strictTLS,
				CACertPath:     creds.CACert,
				TLSPinSHA256:   creds.TLSPin,
				ClientCertPath: creds.Cert,
				ClientKeyPath:  creds.Key,
				Method:         bigip.TransferMethod(method),
				KeepExtracted:  keepExtracted,
				TargetType:     detectedKind,
			}
			defer geoOpts.Zero()

			statusCb := func(status string) {
				if spinner != nil {
					spinner.SetMessage(status)
				}
			}

			res, err := bigip.ApplyGeoIP(ctx, host, zipTarget, geoOpts, statusCb)
			if err != nil {
				if errors.Is(err, context.Canceled) || ctx.Err() != nil {
					if spinner != nil {
						spinner.Abort("GeoIP application cancelled by user.")
					}
					fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
					exitFunc(130)
				}
				if spinner != nil {
					spinner.Fail(fmt.Sprintf("GeoIP application failed: %v", err))
				} else {
					fmt.Fprintf(os.Stderr, "[ERROR] GeoIP application failed: %v\n", err)
				}
				exitFunc(1)
			}

			if spinner != nil {
				spinner.Success(fmt.Sprintf("GeoIP database applied successfully via %s (time: %s)", strings.ToUpper(string(res.MethodUsed)), res.Duration.Round(100*time.Millisecond)))
			}

			if jsonOutput {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(res); err != nil {
					checkErr(ctx, err, "Failed to encode JSON")
				}
			} else {
				fmt.Print(res.Summary())
			}
		}

	case "download", "pull", "fetch":
		if len(positional) != 2 {
			fmt.Fprintf(os.Stderr, "Usage: myf5 %s download <host> <remote-file> [-o <dest>] [--method auto|icontrol|scp] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>]\n", cmdName)
			exitFunc(1)
		}
		host := positional[0]
		remoteFile := positional[1]
		creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp")
		executeDownloadFromApplianceWithTLS(ctx, host, remoteFile, destPath, method, creds.User, port, creds.Identity, creds.KnownHosts, creds.TargetKind, creds.Cert, creds.Key, strictTLS, creds.CACert, creds.TLSPin)

	case "qkview":
		if len(positional) != 1 {
			fmt.Fprintf(os.Stderr, "Usage: myf5 %s qkview <host> [--method auto|icontrol|scp] [--dest <path>] [--user <user>] [--port <port>] [-i <key>] [--known-hosts <path>] [--ca-cert <path>] [--tls-pin <sha256>] [--strict-tls] [--cert <cert>] [--cert-key <key>] [--keep-remote]\n", cmdName)
			exitFunc(1)
		}
		host := positional[0]

		creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp" || method == "ssh")
		targetKind = creds.TargetKind

		pw := creds.Password

		if pw == "" && creds.Identity == "" && creds.Cert == "" {
			if !hasDefaultSSHAuth() && term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Printf("Enter %s password for %s@%s: ", targetKind, creds.User, host)
				bytePw, err := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Println()
				if err == nil {
					pw = strings.TrimRight(string(bytePw), "\r\n")
					// Zero raw password byte buffer immediately to scrub cleartext secret from memory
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

		var requestedFilename string
		if destPath != "" && strings.HasSuffix(destPath, ".qkview") {
			candidate := filepath.Base(destPath)
			if err := bigip.ValidateQKViewFilename(candidate); err == nil {
				requestedFilename = candidate
			}
		}

		var transferMethod bigip.TransferMethod
		switch method {
		case "icontrol":
			transferMethod = bigip.MethodIControl
		case "scp", "ssh":
			transferMethod = bigip.MethodSCP
		default:
			transferMethod = bigip.MethodAuto
		}

		var pwBytes []byte
		if pw != "" {
			pwBytes = []byte(pw)
		}
		qkOpts := bigip.TransferOptions{
			TargetType:     targetKind,
			Method:         transferMethod,
			Username:       creds.User,
			Password:       pw,
			PasswordBytes:  pwBytes,
			Port:           port,
			IdentityFile:   creds.Identity,
			KnownHostsPath: creds.KnownHosts,
			StrictTLS:      strictTLS,
			CACertPath:     creds.CACert,
			TLSPinSHA256:   creds.TLSPin,
			ClientCertPath: creds.Cert,
			ClientKeyPath:  creds.Key,
			Timeout:        30 * time.Second,
		}
		defer qkOpts.Zero()

		// Auto HA peer detection (read-only). With --ha-peers this collects a
		// QKView from every member of the device group, which is what support
		// almost always needs: one bundle per node, captured together.
		targets := detectHATargets(ctx, host, targetKind, creds.User, pw, pwBytes, creds.Cert, creds.Key, port, haPeers, jsonOutput, strictTLS, creds.CACert, creds.TLSPin)

		var failedHosts []string
		for idx, tgt := range targets {
			if banner := describeHATarget(tgt, idx, len(targets)); banner != "" {
				fmt.Print(banner)
			}

			// Per-device filename: a shared --dest .qkview name would have each
			// node overwrite the previous node's bundle.
			deviceFilename := requestedFilename
			if len(targets) > 1 {
				deviceFilename = ""
			}

			ok := collectQKViewFromHost(ctx, tgt, deviceFilename, destPath, keepRemote, len(targets) > 1, qkOpts)
			if !ok {
				failedHosts = append(failedHosts, tgt.Label)
			}
		}

		if len(failedHosts) > 0 {
			fmt.Fprintf(os.Stderr, "\n[ERROR] QKView collection failed on %d of %d appliance(s): %s\n",
				len(failedHosts), len(targets), strings.Join(failedHosts, ", "))
			exitFunc(1)
		}
		if len(targets) > 1 {
			fmt.Printf("\nCollected %d QKView bundle(s) across the HA group.\n", len(targets))
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown %s action '%s'\n", cmdName, action)
		exitFunc(1)
	}
}

func hasDefaultSSHAuth() bool {
	if os.Getenv("SSH_AUTH_SOCK") != "" {
		return true
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	for _, k := range []string{
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(home, ".ssh", "id_rsa"),
		filepath.Join(home, ".ssh", "id_ecdsa"),
	} {
		if _, err := os.Stat(k); err == nil {
			return true
		}
	}
	return false
}

func getSystemInfoTarget(ctx context.Context, target, targetKind, user string, port int, keyPath, method, certPath, certKeyPath string) *bigip.SystemInfo {
	return getSystemInfoTargetWithTLS(ctx, target, targetKind, user, port, keyPath, "", method, certPath, certKeyPath, false, "", "")
}

func getSystemInfoTargetWithKnownHosts(ctx context.Context, target, targetKind, user string, port int, keyPath, knownHostsPath, method, certPath, certKeyPath string) *bigip.SystemInfo {
	return getSystemInfoTargetWithTLS(ctx, target, targetKind, user, port, keyPath, knownHostsPath, method, certPath, certKeyPath, false, "", "")
}

func getSystemInfoTargetWithTLS(ctx context.Context, target, targetKind, user string, port int, keyPath, knownHostsPath, method, certPath, certKeyPath string, strictTLS bool, caCertPath, tlsPin string) *bigip.SystemInfo {
	if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
		info, err := bigip.InspectQKView(target)
		checkErr(ctx, err, fmt.Sprintf("Failed to inspect QKView %s", target))
		return info
	}
	if strings.HasSuffix(strings.ToLower(target), ".qkview") {
		fmt.Fprintf(os.Stderr, "[ERROR] QKView file not found: %s\n", target)
		exitFunc(1)
	}

	host := target
	creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp" || method == "ssh")
	user = creds.User
	certPath = creds.Cert
	certKeyPath = creds.Key
	keyPath = creds.Identity
	knownHostsPath = creds.KnownHosts
	caCertPath = creds.CACert
	tlsPin = creds.TLSPin
	targetKind = creds.TargetKind

	pw := creds.Password
	if pw == "" && keyPath == "" && certPath == "" {
		if !hasDefaultSSHAuth() && term.IsTerminal(int(os.Stdin.Fd())) {
			promptKind := targetKind
			if promptKind == "" || promptKind == "auto" {
				promptKind = "appliance"
			}
			fmt.Printf("Enter %s password for %s@%s: ", promptKind, user, host)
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

	var pwBytes []byte
	if pw != "" {
		pwBytes = []byte(pw)
	}

	info, err := resolveApplianceSystemInfoWithTLS(ctx, host, port, user, pw, pwBytes, keyPath, knownHostsPath, method, targetKind, certPath, certKeyPath, strictTLS, caCertPath, tlsPin)
	checkErr(ctx, err, fmt.Sprintf("Failed to retrieve system info from %s", host))
	return info
}

func resolveApplianceSystemInfo(ctx context.Context, host string, port int, user, pw string, pwBytes []byte, keyPath, method, targetKind, certPath, certKeyPath string) (*bigip.SystemInfo, error) {
	return resolveApplianceSystemInfoWithTLS(ctx, host, port, user, pw, pwBytes, keyPath, "", method, targetKind, certPath, certKeyPath, false, "", "")
}

func resolveApplianceSystemInfoWithKnownHosts(ctx context.Context, host string, port int, user, pw string, pwBytes []byte, keyPath, knownHostsPath, method, targetKind, certPath, certKeyPath string) (*bigip.SystemInfo, error) {
	return resolveApplianceSystemInfoWithTLS(ctx, host, port, user, pw, pwBytes, keyPath, knownHostsPath, method, targetKind, certPath, certKeyPath, false, "", "")
}

func resolveApplianceSystemInfoWithTLS(ctx context.Context, host string, port int, user, pw string, pwBytes []byte, keyPath, knownHostsPath, method, targetKind, certPath, certKeyPath string, strictTLS bool, caCertPath, tlsPin string) (*bigip.SystemInfo, error) {
	copyBytes := func(src []byte) []byte {
		if len(src) == 0 {
			return nil
		}
		dst := make([]byte, len(src))
		copy(dst, src)
		return dst
	}
	if len(pwBytes) > 0 {
		defer auth.ZeroBytes(pwBytes)
	}

	if method == "scp" || method == "ssh" {
		opts := bigip.SCPOptions{
			Host:           host,
			Port:           port,
			Username:       user,
			Password:       pw,
			PasswordBytes:  copyBytes(pwBytes),
			KeyPath:        keyPath,
			KnownHostsPath: knownHostsPath,
			Timeout:        30 * time.Second,
		}
		defer opts.Zero()
		return bigip.GetSystemInfoSSH(ctx, opts)
	}

	client, err := bigip.NewClientWithOptions(bigip.ClientOptions{
		Host:           host,
		Port:           port,
		Username:       user,
		Password:       pw,
		PasswordBytes:  copyBytes(pwBytes),
		TargetType:     targetKind,
		SkipTLSVerify:  !strictTLS,
		CACertPath:     caCertPath,
		TLSPinSHA256:   tlsPin,
		ClientCertPath: certPath,
		ClientKeyPath:  certKeyPath,
	})
	if err == nil {
		defer client.Zero()
		var info *bigip.SystemInfo
		var restErr error
		info, restErr = client.GetSystemInfo(ctx)
		if restErr == nil {
			return info, nil
		}
		if method != "auto" {
			return nil, restErr
		}
		err = restErr
	} else if method != "auto" {
		return nil, err
	}

	if method == "auto" {
		sshPort := 22
		if port > 0 && port != 443 && port != 8443 {
			sshPort = port
		}
		opts := bigip.SCPOptions{
			Host:           host,
			Port:           sshPort,
			Username:       user,
			Password:       pw,
			PasswordBytes:  copyBytes(pwBytes),
			KeyPath:        keyPath,
			KnownHostsPath: knownHostsPath,
			Timeout:        30 * time.Second,
		}
		defer opts.Zero()
		sshInfo, sshErr := bigip.GetSystemInfoSSH(ctx, opts)
		if sshErr == nil {
			return sshInfo, nil
		}
		return nil, fmt.Errorf("iControl REST error: %w; SSH error: %v", err, sshErr)
	}

	return nil, err
}

// executePushToAppliance handles streaming upload of a local file to a BIG-IP or BIG-IQ appliance
// via either iControl REST chunked transfer or SCP over SSH, with automatic seamless fallback between transfer methods.
func executePushToAppliance(
	ctx context.Context,
	host, localPath, method, destPath, user string,
	port int,
	keyPath, targetKind, certPath, certKeyPath string,
	applyGeoIP bool,
	keepExtracted bool,
	jsonOutput bool,
) {
	executePushToApplianceWithTLS(ctx, host, localPath, method, destPath, user, port, keyPath, "", targetKind, certPath, certKeyPath, false, "", "", applyGeoIP, keepExtracted, jsonOutput)
}

func executePushToApplianceWithKnownHosts(
	ctx context.Context,
	host, localPath, method, destPath, user string,
	port int,
	keyPath, knownHostsPath, targetKind, certPath, certKeyPath string,
	applyGeoIP bool,
	keepExtracted bool,
	jsonOutput bool,
) {
	executePushToApplianceWithTLS(ctx, host, localPath, method, destPath, user, port, keyPath, knownHostsPath, targetKind, certPath, certKeyPath, false, "", "", applyGeoIP, keepExtracted, jsonOutput)
}

func executePushToApplianceWithTLS(
	ctx context.Context,
	host, localPath, method, destPath, user string,
	port int,
	keyPath, knownHostsPath, targetKind, certPath, certKeyPath string,
	strictTLS bool,
	caCertPath, tlsPin string,
	applyGeoIP bool,
	keepExtracted bool,
	jsonOutput bool,
) {
	if targetKind == "" {
		targetKind = "BIG-IP"
	}
	if method == "" {
		method = "auto"
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if method != "auto" && method != "icontrol" && method != "scp" && method != "ssh" {
		fmt.Fprintf(os.Stderr, "[ERROR] Invalid push method %q. Valid methods: 'auto', 'icontrol', 'scp'\n", method)
		exitFunc(1)
	}
	if method == "ssh" {
		method = "scp"
	}

	if applyGeoIP {
		if strings.EqualFold(targetKind, "BIG-IQ") {
			fmt.Fprintf(os.Stderr, "[ERROR] GeoIP database updates are only supported on BIG-IP appliances.\n")
			exitFunc(1)
		}
		if destPath == "" {
			destPath = "/var/tmp"
		}
	}

	stat, err := os.Stat(localPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Local file %q does not exist or cannot be read: %v\n", localPath, err)
		exitFunc(1)
	}
	fileSize := stat.Size()
	baseName := filepath.Base(localPath)

	creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp")
	user = creds.User
	certPath = creds.Cert
	certKeyPath = creds.Key
	keyPath = creds.Identity
	knownHostsPath = creds.KnownHosts
	caCertPath = creds.CACert
	tlsPin = creds.TLSPin
	targetKind = creds.TargetKind
	pw := creds.Password

	if pw == "" && keyPath == "" && certPath == "" {
		if !hasDefaultSSHAuth() && term.IsTerminal(int(os.Stdin.Fd())) {
			promptKind := targetKind
			if promptKind == "" || promptKind == "auto" {
				promptKind = "appliance"
			}
			fmt.Printf("Enter %s password for %s@%s: ", promptKind, user, host)
			bytePw, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err == nil {
				pw = strings.TrimRight(string(bytePw), "\r\n")
				// Zero raw password byte buffer immediately to scrub cleartext secret from memory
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

	var pwBytes []byte
	if pw != "" {
		pwBytes = []byte(pw)
	}

	targetKind = detectApplianceKindWithTLS(ctx, host, port, user, pw, pwBytes, certPath, certKeyPath, strictTLS, caCertPath, tlsPin, targetKind)
	if applyGeoIP && strings.EqualFold(targetKind, "BIG-IQ") {
		auth.ZeroBytes(pwBytes)
		fmt.Fprintf(os.Stderr, "[ERROR] Autodetected BIG-IQ appliance on %s: GeoIP database updates are only supported on BIG-IP appliances.\n", host)
		exitFunc(1)
	}

	opts := bigip.TransferOptions{
		TargetType:     targetKind,
		Method:         bigip.TransferMethod(method),
		Username:       user,
		Password:       pw,
		PasswordBytes:  pwBytes,
		Port:           port,
		IdentityFile:   keyPath,
		KnownHostsPath: knownHostsPath,
		StrictTLS:      strictTLS,
		CACertPath:     caCertPath,
		TLSPinSHA256:   tlsPin,
		ClientCertPath: certPath,
		ClientKeyPath:  certKeyPath,
		DestDir:        destPath,
		Timeout:        30 * time.Second,
	}
	defer opts.Zero()

	var bar *progress.Bar
	var renderProgress func(transferred, total int64)
	var logFn bigip.FailoverLogger

	if !jsonOutput {
		fmt.Printf("Pushing %s (%s) to %s (%s) via %s...\n", baseName, downloads.FormatBytes(fileSize), targetKind, host, strings.ToUpper(method))

		renderProgress = func(transferred, total int64) {
			if bar == nil {
				bar = progress.NewBar(0, fmt.Sprintf("Uploading to %s", targetKind))
			}
			bar.Total = total
			bar.Update(transferred)
		}

		logFn = func(format string, args ...any) {
			if bar != nil {
				bar.Abort("Primary upload method failed")
				bar = nil
			}
			fmt.Printf("\n[FALLBACK] "+format+"\n", args...)
		}
	} else {
		logFn = func(format string, args ...any) {
			logger.Get().Info("[FALLBACK] "+format, args...)
		}
	}

	finalPath, methodUsed, err := bigip.PushFileWithFailover(ctx, host, localPath, opts, logFn, renderProgress)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			if bar != nil {
				bar.Abort("Upload cancelled by user.")
			}
			fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
			exitFunc(130)
		}
		if bar != nil {
			bar.Abort(fmt.Sprintf("Upload failed: %v", err))
		} else {
			fmt.Fprintf(os.Stderr, "[ERROR] Upload failed: %v\n", err)
		}
		exitFunc(1)
	}

	if !applyGeoIP {
		if bar != nil {
			bar.Finish(fmt.Sprintf("File successfully pushed to %s (%s) at %s", targetKind, strings.ToUpper(string(methodUsed)), finalPath))
		} else if !jsonOutput {
			fmt.Printf("File successfully pushed to %s (%s) at %s\n", targetKind, strings.ToUpper(string(methodUsed)), finalPath)
		} else {
			res := map[string]any{
				"host":       host,
				"localPath":  localPath,
				"remotePath": finalPath,
				"method":     string(methodUsed),
				"size":       fileSize,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				checkErr(ctx, err, "Failed to encode JSON")
			}
		}
		return
	}

	if bar != nil {
		bar.Finish(fmt.Sprintf("File successfully pushed to %s (%s) at %s", targetKind, strings.ToUpper(string(methodUsed)), finalPath))
	} else if !jsonOutput {
		fmt.Printf("File successfully pushed to %s (%s) at %s\n", targetKind, strings.ToUpper(string(methodUsed)), finalPath)
	}

	var spinner *progress.Spinner
	if !jsonOutput {
		fmt.Println()
		spinner = progress.NewSpinner("Applying GeoIP updates on BIG-IP (extracting RPMs, updating data, loading tmsh)")
		spinner.Start()
	}

	var geoPwBytes []byte
	if pw != "" {
		geoPwBytes = []byte(pw)
	}
	geoOpts := bigip.GeoIPOptions{
		Port:           port,
		Username:       user,
		Password:       pw,
		PasswordBytes:  geoPwBytes,
		IdentityFile:   keyPath,
		KnownHostsPath: knownHostsPath,
		StrictTLS:      strictTLS,
		CACertPath:     caCertPath,
		TLSPinSHA256:   tlsPin,
		ClientCertPath: certPath,
		ClientKeyPath:  certKeyPath,
		Method:         bigip.TransferMethod(method),
		KeepExtracted:  keepExtracted,
		TargetType:     targetKind,
	}
	defer geoOpts.Zero()

	statusCb := func(status string) {
		if spinner != nil {
			spinner.SetMessage(status)
		}
	}

	res, err := bigip.ApplyGeoIP(ctx, host, finalPath, geoOpts, statusCb)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			if spinner != nil {
				spinner.Abort("GeoIP application cancelled by user.")
			}
			fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
			exitFunc(130)
		}
		if spinner != nil {
			spinner.Fail(fmt.Sprintf("GeoIP application failed: %v", err))
		} else {
			fmt.Fprintf(os.Stderr, "[ERROR] GeoIP application failed: %v\n", err)
		}
		exitFunc(1)
	}

	if spinner != nil {
		spinner.Success(fmt.Sprintf("GeoIP database applied successfully via %s (time: %s)", strings.ToUpper(string(res.MethodUsed)), res.Duration.Round(100*time.Millisecond)))
	}

	if jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			checkErr(ctx, err, "Failed to encode JSON")
		}
	} else {
		fmt.Print(res.Summary())
	}
}

// executeDownloadFromAppliance handles streaming download of a remote file from a BIG-IP or BIG-IQ appliance
// via either iControl REST or SCP over SSH, with automatic seamless fallback between transfer methods.
func executeDownloadFromAppliance(
	ctx context.Context,
	host, remotePath, localDest, method, user string,
	port int,
	keyPath, targetKind, certPath, certKeyPath string,
) {
	executeDownloadFromApplianceWithTLS(ctx, host, remotePath, localDest, method, user, port, keyPath, "", targetKind, certPath, certKeyPath, false, "", "")
}

func executeDownloadFromApplianceWithKnownHosts(
	ctx context.Context,
	host, remotePath, localDest, method, user string,
	port int,
	keyPath, knownHostsPath, targetKind, certPath, certKeyPath string,
) {
	executeDownloadFromApplianceWithTLS(ctx, host, remotePath, localDest, method, user, port, keyPath, knownHostsPath, targetKind, certPath, certKeyPath, false, "", "")
}

func executeDownloadFromApplianceWithTLS(
	ctx context.Context,
	host, remotePath, localDest, method, user string,
	port int,
	keyPath, knownHostsPath, targetKind, certPath, certKeyPath string,
	strictTLS bool,
	caCertPath, tlsPin string,
) {
	if targetKind == "" {
		targetKind = "BIG-IP"
	}
	if method == "" {
		method = "auto"
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if method != "auto" && method != "icontrol" && method != "scp" && method != "ssh" {
		fmt.Fprintf(os.Stderr, "[ERROR] Invalid download method %q. Valid methods: 'auto', 'icontrol', 'scp'\n", method)
		exitFunc(1)
	}
	if method == "ssh" {
		method = "scp"
	}

	if err := bigip.ValidateApplianceDownloadPath(remotePath); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
		exitFunc(1)
	}

	if localDest == "" {
		base := path.Base(path.Clean(remotePath))
		if base == "" || base == "." || base == "/" {
			base = "appliance_download"
		}
		localDest = filepath.Join(getDefaultDownloadsDir(), base)
	}

	creds := resolveApplianceCredsWithTLS(host, targetKind, user, certPath, certKeyPath, keyPath, knownHostsPath, caCertPath, tlsPin, method == "scp")
	user = creds.User
	certPath = creds.Cert
	certKeyPath = creds.Key
	keyPath = creds.Identity
	knownHostsPath = creds.KnownHosts
	caCertPath = creds.CACert
	tlsPin = creds.TLSPin
	targetKind = creds.TargetKind
	pw := creds.Password

	if pw == "" && keyPath == "" && certPath == "" {
		if !hasDefaultSSHAuth() && term.IsTerminal(int(os.Stdin.Fd())) {
			promptKind := targetKind
			if promptKind == "" || promptKind == "auto" {
				promptKind = "appliance"
			}
			fmt.Printf("Enter %s password for %s@%s: ", promptKind, user, host)
			bytePw, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err == nil {
				pw = strings.TrimRight(string(bytePw), "\r\n")
				// Zero raw password byte buffer immediately to scrub cleartext secret from memory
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

	var pwBytes []byte
	if pw != "" {
		pwBytes = []byte(pw)
	}

	targetKind = detectApplianceKindWithTLS(ctx, host, port, user, pw, pwBytes, certPath, certKeyPath, strictTLS, caCertPath, tlsPin, targetKind)

	opts := bigip.TransferOptions{
		TargetType:     targetKind,
		Method:         bigip.TransferMethod(method),
		Username:       user,
		Password:       pw,
		PasswordBytes:  pwBytes,
		Port:           port,
		IdentityFile:   keyPath,
		KnownHostsPath: knownHostsPath,
		StrictTLS:      strictTLS,
		CACertPath:     caCertPath,
		TLSPinSHA256:   tlsPin,
		ClientCertPath: certPath,
		ClientKeyPath:  certKeyPath,
		Timeout:        30 * time.Second,
	}
	defer opts.Zero()

	fmt.Printf("Downloading %s from %s (%s) via %s...\n", remotePath, targetKind, host, strings.ToUpper(method))

	var bar *progress.Bar
	renderProgress := func(transferred, total int64) {
		if bar == nil {
			bar = progress.NewBar(0, fmt.Sprintf("Downloading from %s", targetKind))
		}
		bar.Total = total
		bar.Update(transferred)
	}

	logFn := func(format string, args ...any) {
		if bar != nil {
			bar.Abort("Primary download method failed")
			bar = nil
		}
		fmt.Printf("\n[FALLBACK] "+format+"\n", args...)
	}

	savedPath, methodUsed, err := bigip.DownloadFileWithFailover(ctx, host, remotePath, localDest, opts, logFn, renderProgress)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			if bar != nil {
				bar.Abort("Download cancelled by user.")
			}
			fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
			exitFunc(130)
		}
		if bar != nil {
			bar.Abort(fmt.Sprintf("Download failed: %v", err))
		} else {
			fmt.Fprintf(os.Stderr, "[ERROR] Download failed: %v\n", err)
		}
		exitFunc(1)
	}
	if bar != nil {
		bar.Finish(fmt.Sprintf("File successfully downloaded from %s (%s) to %s", targetKind, strings.ToUpper(string(methodUsed)), savedPath))
	} else {
		fmt.Printf("File successfully downloaded from %s (%s) to %s\n", targetKind, strings.ToUpper(string(methodUsed)), savedPath)
	}
}
