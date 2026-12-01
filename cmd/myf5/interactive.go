package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unicode"

	"myf5-cli/pkg/client"

	"golang.org/x/term"
)

type exitPanic struct {
	code int
}

var (
	exitFunc                      = os.Exit
	isTerminalFunc                = term.IsTerminal
	makeRawFunc                   = term.MakeRaw
	restoreTerminalFunc           = term.Restore
	interactiveIn       io.Reader = os.Stdin
	interactiveOut      io.Writer = os.Stdout
)

// startInteractive launches the interactive CLI shell with command history
// and tab-completion.
func startInteractive() {
	fd := int(os.Stdin.Fd())
	if !isTerminalFunc(fd) {
		fmt.Fprintln(os.Stderr, "[ERROR] Interactive mode requires a terminal TTY.")
		exitFunc(1)
		return
	}

	fmt.Printf(`========================================================================
  myf5 Interactive Shell (v%s)
  Type 'help' for available commands, 'exit' or Ctrl-D to quit.
  Press TAB to autocomplete commands, subcommands, and flags.
========================================================================
`, Version)

	// Intercept exitFunc so commands do not kill the interactive shell
	prevExit := exitFunc
	exitFunc = func(code int) {
		panic(exitPanic{code: code})
	}
	defer func() {
		exitFunc = prevExit
	}()

	for {
		// Put terminal in raw mode for line editing, history, and tab completion
		oldState, err := makeRawFunc(fd)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Failed to set raw terminal: %v\n", err)
			return
		}

		terminal := term.NewTerminal(struct {
			io.Reader
			io.Writer
		}{interactiveIn, interactiveOut}, "myf5> ")

		terminal.AutoCompleteCallback = func(line string, pos int, key rune) (string, int, bool) {
			if key != '\t' {
				return "", 0, false
			}
			return completeLine(line, pos)
		}

		line, err := terminal.ReadLine()
		_ = restoreTerminalFunc(fd, oldState)

		if err != nil {
			// EOF (Ctrl-D) or terminal closed
			fmt.Println("\nExiting interactive shell.")
			return
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if trimmed == "exit" || trimmed == "quit" || trimmed == "q" {
			fmt.Println("Goodbye.")
			return
		}

		if trimmed == "clear" || trimmed == "cls" {
			fmt.Print("\033[H\033[2J")
			continue
		}

		args, err := splitCommandLine(trimmed)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] Syntax error: %v\n", err)
			continue
		}
		if len(args) == 0 {
			continue
		}

		// Execute command in-process with panic recovery for exitFunc
		runSafely(args)
	}
}

// runSafely executes a command line with an isolated per-command signal context, recovering from exitPanic.
func runSafely(rawArgs []string) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(exitPanic); ok {
				// Handled command exit; return to prompt
				return
			}
			// Unexpected panic: rethrow
			panic(r)
		}
	}()

	args, proxyFlag := extractProxyFlag(rawArgs)
	if proxyFlag != "" {
		if err := client.SetGlobalProxy(proxyFlag); err != nil {
			fmt.Fprintf(os.Stderr, "Error setting proxy: %v\n", err)
			return
		}
	}
	if len(args) == 0 {
		return
	}

	// Create an isolated context for this interactive command invocation.
	// Hitting Ctrl+C cancels only this command's execution and cleanly returns to the shell prompt.
	cmdCtx, cmdCancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cmdCancel()

	executeSubcommand(cmdCtx, args[0], args[1:])
}

// splitCommandLine splits a string into arguments respecting single and double quotes.
func splitCommandLine(line string) ([]string, error) {
	var args []string
	var current strings.Builder
	var inQuote rune
	var escaped bool

	for _, r := range line {
		if escaped {
			current.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			} else {
				current.WriteRune(r)
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			continue
		}
		if unicode.IsSpace(r) {
			if current.Len() > 0 {
				args = append(args, current.String())
				current.Reset()
			}
			continue
		}
		current.WriteRune(r)
	}

	if inQuote != 0 {
		return nil, fmt.Errorf("unclosed quotation mark (%c)", inQuote)
	}
	if current.Len() > 0 {
		args = append(args, current.String())
	}
	return args, nil
}

// completeLine returns the autocompletion replacement for line up to pos.
func completeLine(line string, pos int) (string, int, bool) {
	prefix := line[:pos]
	lastSpace := strings.LastIndex(prefix, " ")

	var currentWord string
	var head string
	if lastSpace == -1 {
		currentWord = prefix
		head = ""
	} else {
		currentWord = prefix[lastSpace+1:]
		head = prefix[:lastSpace+1]
	}

	words := strings.Fields(prefix)
	var candidates []string

	// If completing the first word (or line is empty)
	if lastSpace == -1 || (len(words) == 1 && !strings.HasSuffix(prefix, " ")) {
		candidates = []string{
			"downloads",
			"cases",
			"wizard",
			"ihealth",
			"bigip",
			"bigiq",
			"f5os",
			"push",
			"pull",
			"geoip",
			"proxy",
			"doctor",
			"interactive",
			"version",
			"help",
			"clear",
			"exit",
			"quit",
		}
	} else if len(words) >= 1 {
		cmd := strings.ToLower(words[0])
		switch cmd {
		case "downloads", "download":
			candidates = []string{
				"browse", "get", "families", "lines", "versions", "containers", "files",
				"--proxy", "--output", "--profile", "--push", "--push-to", "--push-method", "--push-dest",
				"--push-user", "--push-port", "--push-key", "--push-known-hosts", "--push-target",
				"--push-cert", "--push-cert-key", "--apply-geoip", "--keep-extracted",
			}
		case "cases", "case":
			candidates = []string{
				"list", "get", "comment", "create", "wizard", "metadata",
				"--proxy", "--json", "--all", "--family", "--product", "--version", "--serial",
				"--subscription", "--subject", "--description", "--priority", "--reason", "--email",
				"--contact-method", "--timezone", "--hostname", "--customer-ticket", "--dry-run", "--wizard",
			}
		case "ihealth":
			candidates = []string{"list", "upload", "--proxy", "--json"}
		case "bigip":
			candidates = []string{
				"ready", "info", "serial", "qkview", "push", "download", "geoip",
				"--proxy", "--method", "--user", "--port", "--dest", "-i", "--known-hosts",
				"--cert", "--cert-key", "--apply-geoip", "--keep-extracted",
				"--json", "--keep-remote",
			}
		case "bigiq":
			candidates = []string{
				"ready", "info", "serial", "qkview", "push", "download",
				"--proxy", "--method", "--user", "--port", "--dest", "-i", "--known-hosts",
				"--cert", "--cert-key", "--keep-remote", "--json",
			}
		case "f5os":
			candidates = []string{
				"ready", "info", "serial", "qkview", "push", "pull", "ls",
				"--proxy", "--method", "--user", "--port", "--ssh-port", "--dest", "-o",
				"--filename", "--exclude-cores", "--max-file-size", "--keep-remote", "--list", "--images",
				"-i", "--known-hosts", "--ca-cert", "--tls-pin", "--cert", "--cert-key", "--insecure", "--json",
			}
		case "push":
			candidates = []string{
				"--proxy", "--method", "--dest", "--target", "--user", "--port", "-i", "--known-hosts",
				"--cert", "--cert-key", "--apply-geoip", "--keep-extracted", "--json",
			}
		case "pull", "fetch":
			candidates = []string{
				"--proxy", "-o", "--method", "--target", "--user", "--port", "-i", "--known-hosts",
				"--cert", "--cert-key",
			}
		case "geoip":
			candidates = []string{
				"--proxy", "--method", "--dest", "--user", "--port", "-i", "--known-hosts",
				"--cert", "--cert-key", "--keep-extracted", "--json",
			}
		case "proxy":
			candidates = []string{"show", "set", "clear", "--help"}
		case "doctor":
			candidates = []string{"--configure", "--init", "--profile", "--no-prompt", "--proxy", "--help"}
		case "wizard", "interactive", "version", "help", "clear", "exit", "quit":
			candidates = []string{"--help"}
		}
	}

	// Filter matching candidates
	var matches []string
	for _, c := range candidates {
		if strings.HasPrefix(c, currentWord) {
			matches = append(matches, c)
		}
	}

	if len(matches) == 0 {
		return "", 0, false
	}

	if len(matches) == 1 {
		replacement := head + matches[0] + " " + line[pos:]
		newPos := len(head) + len(matches[0]) + 1
		return replacement, newPos, true
	}

	// Multiple matches: find longest common prefix
	lcp := longestCommonPrefix(matches)
	if len(lcp) > len(currentWord) {
		replacement := head + lcp + line[pos:]
		newPos := len(head) + len(lcp)
		return replacement, newPos, true
	}

	// Cannot extend further: display options cleanly
	fmt.Printf("\n%s\n", strings.Join(matches, "  "))
	return line, pos, true
}

func longestCommonPrefix(strs []string) string {
	if len(strs) == 0 {
		return ""
	}
	prefix := strs[0]
	for _, s := range strs[1:] {
		for !strings.HasPrefix(s, prefix) {
			if len(prefix) == 0 {
				return ""
			}
			prefix = prefix[:len(prefix)-1]
		}
	}
	return prefix
}
