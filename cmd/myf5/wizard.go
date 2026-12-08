package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"myf5-cli/pkg/auth"
	"myf5-cli/pkg/bigip"
	"myf5-cli/pkg/cases"
	"myf5-cli/pkg/f5os"
)

// CaseWizardOptions holds pre-populated defaults for the support case wizard.
type CaseWizardOptions struct {
	ProductFamily        string
	Product              string
	Version              string
	SerialNumber         string
	SubscriptionID       string
	Hostname             string
	Subject              string
	Description          string
	Priority             string
	ReasonForContact     string
	ContactEmail         string
	ContactMethod        string
	Timezone             string
	CustomerTicketNumber string
}

// Injectable fetchers for Step 1 live appliance auto-detection (overridden in unit tests).
var (
	wizardFetchBIGIPInfo = func(ctx context.Context, host, user string, pwBytes []byte, keyPath, knownHosts, method string) (*bigip.SystemInfo, error) {
		if fi, err := os.Stat(host); err == nil && !fi.IsDir() {
			return bigip.InspectQKView(host)
		}
		pw := ""
		if len(pwBytes) > 0 {
			pw = string(pwBytes)
		}
		caCert := strings.TrimSpace(os.Getenv("BIGIP_CA_CERT"))
		if caCert == "" {
			caCert = strings.TrimSpace(os.Getenv("BIGIQ_CA_CERT"))
		}
		tlsPin := strings.TrimSpace(os.Getenv("BIGIP_TLS_PIN"))
		if tlsPin == "" {
			tlsPin = strings.TrimSpace(os.Getenv("BIGIQ_TLS_PIN"))
		}
		return resolveApplianceSystemInfoWithTLS(ctx, host, 0, user, pw, cloneSecretBytes(pwBytes), keyPath, knownHosts, method, "auto", "", "", false, caCert, tlsPin)
	}
	wizardFetchF5OSInfo = func(ctx context.Context, host, user string, pwBytes []byte, keyPath, knownHosts, tlsPin, caCert, method string, insecure bool) (*f5os.SystemInfo, error) {
		creds := resolveF5OSCreds(user, 0, 0, keyPath, knownHosts, caCert, tlsPin, "", "")
		if len(pwBytes) > 0 {
			creds.Password = string(pwBytes)
		}
		return fetchF5OSSystemInfo(ctx, host, creds, pwBytes, method, insecure)
	}

	// wizardDetectHAPeers performs read-only HA peer detection for Step 1.
	// It never changes any device's active/standby role.
	//
	// Detection is a convenience, never something the operator waits on: it is
	// bounded by its own short timeout so an unroutable or silently-dropping
	// host cannot stall the wizard behind a full-length TCP connect.
	wizardDetectHAPeers = func(ctx context.Context, host, user string, pwBytes []byte) (*bigip.HAGroup, error) {
		pw := ""
		if len(pwBytes) > 0 {
			pw = string(pwBytes)
		}
		c, err := bigip.NewClientWithOptions(bigip.ClientOptions{
			Host:          host,
			Username:      user,
			Password:      pw,
			PasswordBytes: cloneSecretBytes(pwBytes),
			TargetType:    "BIG-IP",
			SkipTLSVerify: true,
			CACertPath:    strings.TrimSpace(os.Getenv("BIGIP_CA_CERT")),
			TLSPinSHA256:  strings.TrimSpace(os.Getenv("BIGIP_TLS_PIN")),
			Timeout:       haDetectTimeout,
		})
		if err != nil {
			return nil, err
		}
		defer c.Zero()

		detectCtx, cancel := context.WithTimeout(ctx, haDetectTimeout)
		defer cancel()
		return c.DiscoverHAPeers(detectCtx)
	}
)

// haDetectTimeout bounds wizard HA peer detection. It is deliberately short:
// detection is optional metadata, and the wizard must stay responsive when the
// appliance is unreachable.
const haDetectTimeout = 10 * time.Second

// detectSystemTimezone returns an F5-compatible timezone string, e.g. "(GMT -05:00) EST".
func detectSystemTimezone() string {
	zoneName, offsetSecs := time.Now().Zone()
	hours := offsetSecs / 3600
	mins := (offsetSecs % 3600) / 60
	if mins < 0 {
		mins = -mins
	}
	sign := "+"
	if offsetSecs < 0 {
		sign = "-"
		if hours < 0 {
			hours = -hours
		}
	}
	return fmt.Sprintf("(GMT %s%02d:%02d) %s", sign, hours, mins, zoneName)
}

// sanitizeDefaultsAgainstSchema clears any pre-populated wizard default that is not present in
// the discovered MyF5 payload schema, ensuring the wizard never offers an invalid default value.
func sanitizeDefaultsAgainstSchema(opts *CaseWizardOptions, schema *cases.CaseMetadataSchema) {
	if opts == nil || schema == nil {
		return
	}

	if len(schema.ProductFamilies) > 0 {
		if canonFam, ok := schema.HasProductFamily(opts.ProductFamily); ok {
			opts.ProductFamily = canonFam
		} else {
			opts.ProductFamily = ""
			opts.Product = ""
			opts.Version = ""
		}
	}

	if opts.ProductFamily != "" {
		prods := schema.ProductsFor(opts.ProductFamily)
		if len(prods) > 0 {
			if canonProd, ok := schema.HasProduct(opts.ProductFamily, opts.Product); ok {
				opts.Product = canonProd
			} else {
				opts.Product = ""
				opts.Version = ""
			}
		}
	} else if len(schema.ProductFamilies) > 0 {
		opts.Product = ""
		opts.Version = ""
	}

	if opts.ProductFamily != "" && opts.Product != "" {
		vers := schema.VersionsFor(opts.ProductFamily, opts.Product)
		if len(vers) > 0 {
			if canonVer, ok := schema.HasVersion(opts.ProductFamily, opts.Product, opts.Version); ok {
				opts.Version = canonVer
			} else if stripped := f5os.StripBuildSuffix(opts.Version); stripped != opts.Version {
				if canonVer, ok := schema.HasVersion(opts.ProductFamily, opts.Product, stripped); ok {
					opts.Version = canonVer
				} else {
					opts.Version = ""
				}
			} else {
				opts.Version = ""
			}
		}
	} else if len(schema.ProductFamilies) > 0 {
		opts.Version = ""
	}

	if len(schema.Priorities) > 0 {
		if canonPrio, ok := schema.HasPriority(opts.Priority); ok {
			opts.Priority = canonPrio
		} else {
			opts.Priority = ""
		}
	}

	if len(schema.ReasonsForContact) > 0 {
		if canonReason, ok := schema.HasReasonForContact(opts.ReasonForContact); ok {
			opts.ReasonForContact = canonReason
		} else {
			opts.ReasonForContact = ""
		}
	}

	if len(schema.PreferredContactMethods) > 0 {
		if canonMethod, ok := schema.HasContactMethod(opts.ContactMethod); ok {
			opts.ContactMethod = canonMethod
		} else {
			opts.ContactMethod = ""
		}
	}

	if len(schema.TimeZones) > 0 {
		if canonTZ, ok := schema.HasTimeZone(opts.Timezone); ok {
			opts.Timezone = canonTZ
		} else {
			opts.Timezone = schema.MatchSystemTimeZone(time.Now())
		}
	}
}

// mapBIGIPProductCandidate derives a single valid MyF5 product name (e.g. "BIG-IP LTM", "BIG-IQ")
// from discovered appliance metadata. It NEVER synthesizes hardware platform names like "BIG-IP Z100".
func mapBIGIPProductCandidate(info *bigip.SystemInfo, schema *cases.CaseMetadataSchema) (string, string) {
	if info == nil {
		return "", ""
	}
	family := "BIG-IP"
	if info.IsBIGIQ() {
		return family, "BIG-IQ"
	}

	moduleMap := map[string]string{
		"ltm":   "BIG-IP LTM",
		"gtm":   "BIG-IP DNS",
		"dns":   "BIG-IP DNS",
		"apm":   "BIG-IP APM",
		"asm":   "BIG-IP ASM",
		"awaf":  "BIG-IP Advanced WAF",
		"afm":   "BIG-IP AFM",
		"cgnat": "BIG-IP CGNAT",
		"lc":    "BIG-IP LC",
		"pem":   "BIG-IP PEM",
		"sslo":  "BIG-IP SSLO",
		"avr":   "BIG-IP AVR",
		"fps":   "BIG-IP FPS",
		"ilx":   "BIG-IP LTM",
	}

	// Prefer a concrete provisioned module present in the schema (if discovered).
	modNames := make([]string, 0, len(info.ProvisionedModules))
	for mod, level := range info.ProvisionedModules {
		lvl := strings.ToLower(strings.TrimSpace(level))
		if lvl == "" || lvl == "none" {
			continue
		}
		modNames = append(modNames, strings.ToLower(strings.TrimSpace(mod)))
	}
	sort.Strings(modNames)

	var firstMapped string
	for _, mod := range modNames {
		if prod, ok := moduleMap[mod]; ok {
			if firstMapped == "" {
				firstMapped = prod
			}
			if schema != nil {
				if canon, valid := schema.HasProduct(family, prod); valid {
					return family, canon
				}
			}
		}
	}
	if firstMapped != "" {
		return family, firstMapped
	}

	// Fall back to CaseAttributes["product"] only if it is not a slash-joined list and matches schema (when discovered).
	if p := strings.TrimSpace(info.CaseAttributes["product"]); p != "" && !strings.Contains(p, "/") {
		if schema != nil {
			if canon, valid := schema.HasProduct(family, p); valid {
				return family, canon
			}
			return family, ""
		}
		return family, p
	}
	return family, ""
}

// applyBIGIPSystemInfoToWizard populates wizard options from a discovered BIG-IP/BIG-IQ SystemInfo
// and strictly validates all defaults against the discovered MyF5 schema (if available).
func applyBIGIPSystemInfoToWizard(info *bigip.SystemInfo, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema) {
	if info == nil || opts == nil {
		return
	}
	info.PopulateCaseAttributes()
	if sn := info.PreferredSerialNumber(); sn != "" {
		opts.SerialNumber = sn
	}
	if info.Version != "" {
		opts.Version = info.Version
	}
	if info.Hostname != "" {
		opts.Hostname = info.Hostname
	}
	fam, prod := mapBIGIPProductCandidate(info, schema)
	opts.ProductFamily = fam
	opts.Product = prod
	sanitizeDefaultsAgainstSchema(opts, schema)
}

// applyF5OSSystemInfoToWizard populates wizard options from a discovered F5OS SystemInfo
// and strictly validates all defaults against the discovered MyF5 schema (if available).
func applyF5OSSystemInfoToWizard(info *f5os.SystemInfo, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema) {
	if info == nil || opts == nil {
		return
	}
	info.PopulateCaseAttributes()
	opts.ProductFamily = "BIG-IP"
	opts.Product = "F5OS"
	if info.Version != "" {
		opts.Version = f5os.StripBuildSuffix(info.Version)
	}
	if sn := info.PreferredSerialNumber(); sn != "" {
		opts.SerialNumber = sn
	}
	if hn := info.PreferredHostname(); hn != "" {
		opts.Hostname = hn
	}
	sanitizeDefaultsAgainstSchema(opts, schema)
}

func expandHomePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// promptWizardSecret prompts for a password without echoing when reading from a live terminal TTY,
// or reads a trimmed line from reader in non-TTY / test mode. Returns a []byte buffer the caller must zero.
func promptWizardSecret(reader *bufio.Reader, in io.Reader, out io.Writer, prompt string, hasEnvFallback bool) ([]byte, error) {
	if hasEnvFallback {
		fmt.Fprintf(out, "%s (press Enter to use env var): ", prompt)
	} else {
		fmt.Fprintf(out, "%s: ", prompt)
	}
	if f, ok := in.(*os.File); ok && isTerminalFunc(int(f.Fd())) {
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(string(b), "\r\n")
		auth.ZeroBytes(b)
		if trimmed == "" {
			return nil, nil
		}
		return []byte(trimmed), nil
	}
	val, err := readWizardLine(reader)
	if err != nil {
		return nil, err
	}
	if val == "" {
		return nil, nil
	}
	return []byte(val), nil
}

// readWizardLine reads a trimmed line from reader.
func readWizardLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	trimmed := strings.TrimSpace(line)
	if err != nil {
		if errors.Is(err, io.EOF) && trimmed != "" {
			return trimmed, nil
		}
		return trimmed, err
	}
	return trimmed, nil
}

// promptWithDefault prompts the user with an optional default value.
func promptWithDefault(reader *bufio.Reader, out io.Writer, prompt, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(out, "%s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(out, "%s: ", prompt)
	}
	val, err := readWizardLine(reader)
	if err != nil {
		if errors.Is(err, io.EOF) && def != "" {
			return def, nil
		}
		return "", err
	}
	if val == "" {
		return def, nil
	}
	return val, nil
}

// promptRequired prompts until a non-empty string is provided or EOF occurs.
func promptRequired(reader *bufio.Reader, out io.Writer, prompt, def string) (string, error) {
	for {
		val, err := promptWithDefault(reader, out, prompt, def)
		if err != nil {
			return "", err
		}
		if val != "" {
			return val, nil
		}
		fmt.Fprintln(out, "  [!] This field is required by the MyF5 API. Please enter a value.")
	}
}

// ErrWizardBack signals that the user requested to navigate back to the previous step or prompt.
var ErrWizardBack = errors.New("wizard: back to previous step")

// isBackCommand reports whether an input string indicates a back request.
func isBackCommand(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return s == ":b" || s == ":back" || s == "back" || s == "b"
}

// promptNavField prompts with an optional default value, returning ErrWizardBack if user inputs a back command.
func promptNavField(reader *bufio.Reader, out io.Writer, prompt, def string) (string, error) {
	val, err := promptWithDefault(reader, out, prompt, def)
	if err != nil {
		return "", err
	}
	if isBackCommand(val) {
		return "", ErrWizardBack
	}
	return val, nil
}

// promptRequiredNavField prompts until a non-empty value is provided, returning ErrWizardBack on back commands.
func promptRequiredNavField(reader *bufio.Reader, out io.Writer, prompt, def string) (string, error) {
	for {
		val, err := promptNavField(reader, out, prompt, def)
		if err != nil {
			return "", err
		}
		if val != "" {
			return val, nil
		}
		fmt.Fprintln(out, "  [!] This field is required by the MyF5 API. Please enter a value.")
	}
}

// editInExternalEditor opens the user's preferred text editor to compose or edit multiline text.
func editInExternalEditor(initialContent string) (string, error) {
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = os.Getenv("VISUAL")
	}
	if editor == "" {
		if runtime.GOOS == "windows" {
			editor = "notepad.exe"
		} else {
			for _, ed := range []string{"nano", "vim", "vi"} {
				if p, err := exec.LookPath(ed); err == nil && p != "" {
					editor = ed
					break
				}
			}
		}
	}
	if editor == "" {
		return "", errors.New("no text editor found in environment ($EDITOR or nano/vim/notepad)")
	}

	tmpFile, err := os.CreateTemp("", "myf5-case-*.txt")
	if err != nil {
		return "", fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if initialContent != "" {
		if _, err := tmpFile.WriteString(initialContent); err != nil {
			tmpFile.Close()
			return "", err
		}
	}
	tmpFile.Close()

	cmd := exec.Command(editor, tmpPath)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("editor failed: %w", err)
	}

	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return "", fmt.Errorf("failed to read temp file: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

// promptMultilineBuffer provides an interactive multiline buffer editor.
func promptMultilineBuffer(reader *bufio.Reader, out io.Writer, title string, initialText string) (string, error) {
	fmt.Fprintf(out, "\n--- %s ---\n", title)
	fmt.Fprintln(out, "Enter notes/description line by line.")
	fmt.Fprintln(out, "Finish input: type '.' on an empty line or ':done'")
	fmt.Fprintln(out, "Commands:")
	fmt.Fprintln(out, "  :u / :undo   - Undo / remove the last line entered")
	fmt.Fprintln(out, "  :p / :show   - Preview current buffer with line numbers")
	fmt.Fprintln(out, "  :e / :edit   - Open buffer in external editor ($EDITOR / nano / vim / notepad)")
	fmt.Fprintln(out, "  :c / :clear  - Clear all entered lines")
	fmt.Fprintln(out, "  :b / :back   - Cancel buffer entry and return to previous field")
	fmt.Fprintln(out, "--------------------------------------------------------")

	var lines []string
	if strings.TrimSpace(initialText) != "" {
		for _, l := range strings.Split(initialText, "\n") {
			lines = append(lines, l)
		}
		fmt.Fprintf(out, "Pre-populated buffer (%d line(s)):\n", len(lines))
		for i, l := range lines {
			fmt.Fprintf(out, "  [%d] %s\n", i+1, l)
		}
		fmt.Fprintln(out, "(Type '.' to keep current lines, or continue adding lines below:)")
	}

	for {
		fmt.Fprintf(out, "[%d] > ", len(lines)+1)
		line, err := reader.ReadString('\n')
		lineTrimmed := strings.TrimRight(line, "\r\n")

		if err != nil {
			if errors.Is(err, io.EOF) {
				if lineTrimmed != "" {
					cmd := strings.TrimSpace(lineTrimmed)
					if cmd == "." || cmd == ":done" {
						break
					}
					lines = append(lines, lineTrimmed)
				}
				break
			}
			return "", err
		}

		trimmedCmd := strings.TrimSpace(lineTrimmed)
		switch {
		case trimmedCmd == "." || trimmedCmd == ":done":
			goto finish
		case trimmedCmd == ":u" || trimmedCmd == ":undo":
			if len(lines) == 0 {
				fmt.Fprintln(out, "  [!] Buffer is empty; nothing to undo.")
			} else {
				last := lines[len(lines)-1]
				lines = lines[:len(lines)-1]
				fmt.Fprintf(out, "  [undo] Removed line %d: %q\n", len(lines)+1, last)
			}
		case trimmedCmd == ":p" || trimmedCmd == ":show" || trimmedCmd == ":list":
			if len(lines) == 0 {
				fmt.Fprintln(out, "  [buffer is currently empty]")
			} else {
				fmt.Fprintf(out, "--- Current Buffer (%d line(s)) ---\n", len(lines))
				for i, l := range lines {
					fmt.Fprintf(out, "  [%d] %s\n", i+1, l)
				}
				fmt.Fprintln(out, "-----------------------------------")
			}
		case trimmedCmd == ":e" || trimmedCmd == ":edit":
			curText := strings.Join(lines, "\n")
			edited, edErr := editInExternalEditor(curText)
			if edErr != nil {
				fmt.Fprintf(out, "  [!] Could not launch editor: %v\n", edErr)
			} else {
				lines = nil
				if strings.TrimSpace(edited) != "" {
					for _, l := range strings.Split(edited, "\n") {
						lines = append(lines, l)
					}
				}
				fmt.Fprintf(out, "  [editor] Buffer updated (%d line(s) loaded).\n", len(lines))
			}
		case trimmedCmd == ":c" || trimmedCmd == ":clear":
			lines = nil
			fmt.Fprintln(out, "  [buffer cleared]")
		case trimmedCmd == ":b" || trimmedCmd == ":back" || trimmedCmd == ":cancel":
			return "", ErrWizardBack
		default:
			lines = append(lines, lineTrimmed)
		}
	}

finish:
	content := strings.TrimSpace(strings.Join(lines, "\n"))
	return content, nil
}

// promptMultilineDescription provides robust description input.
func promptMultilineDescription(reader *bufio.Reader, out io.Writer, def string) (string, error) {
	fmt.Fprintln(out, "Detailed Problem Description:")
	fmt.Fprintln(out, "  (Type description, ':m' for multiline buffer, ':e' for editor, ':b' for back, or Enter to reuse default)")
	if def != "" {
		displayDef := def
		if len(displayDef) > 50 {
			displayDef = displayDef[:47] + "..."
		}
		fmt.Fprintf(out, "  Default: %q\n", displayDef)
	}
	fmt.Fprint(out, "Description: ")

	line, err := reader.ReadString('\n')
	trimmed := strings.TrimRight(line, "\r\n")

	if err != nil && errors.Is(err, io.EOF) && strings.TrimSpace(trimmed) == "" {
		if def != "" {
			return def, nil
		}
		return "", err
	}

	trimmedSpace := strings.TrimSpace(trimmed)
	if trimmedSpace == "" {
		if def != "" {
			return def, nil
		}
		return promptMultilineDescription(reader, out, def)
	}

	if isBackCommand(trimmedSpace) {
		return "", ErrWizardBack
	}

	if trimmedSpace == ":e" || trimmedSpace == ":edit" {
		edited, edErr := editInExternalEditor(def)
		if edErr != nil {
			fmt.Fprintf(out, "  [!] Could not launch editor: %v\n", edErr)
			return promptMultilineDescription(reader, out, def)
		}
		if edited == "" {
			edited = def
		}
		return edited, nil
	}

	if trimmedSpace == ":m" || trimmedSpace == ":multiline" {
		bufContent, bufErr := promptMultilineBuffer(reader, out, "Case Description Buffer", "")
		if bufErr != nil {
			if errors.Is(bufErr, ErrWizardBack) {
				return promptMultilineDescription(reader, out, def)
			}
			return "", bufErr
		}
		if bufContent == "" {
			bufContent = def
		}
		return bufContent, nil
	}

	return trimmed, nil
}

func wizardReasonOptions(schema *cases.CaseMetadataSchema) []string {
	if schema != nil && len(schema.ReasonsForContact) > 0 {
		return schema.ReasonsForContact
	}
	return cases.DefaultReasonsForContact
}

func wizardContactMethodHint(schema *cases.CaseMetadataSchema) string {
	methods := cases.DefaultPreferredContactMethods
	if schema != nil && len(schema.PreferredContactMethods) > 0 {
		methods = schema.PreferredContactMethods
	}
	return fmt.Sprintf("Preferred Contact Method (%s)", strings.Join(methods, ", "))
}

func wizardFamilyPromptLabel(schema *cases.CaseMetadataSchema) string {
	if schema != nil && len(schema.ProductFamilies) > 0 {
		return fmt.Sprintf("Product Family (%s)", strings.Join(schema.ProductFamilies, ", "))
	}
	return "Product Family (e.g. BIG-IP, NGINX, Aspen Mesh, AI Security)"
}

func wizardProductPromptLabel(schema *cases.CaseMetadataSchema, family string) string {
	if schema != nil {
		prods := schema.ProductsFor(family)
		if len(prods) > 0 {
			sample := prods
			suffix := ""
			if len(sample) > 5 {
				sample = sample[:5]
				suffix = ", ..."
			}
			return fmt.Sprintf("Product Name (e.g. %s%s)", strings.Join(sample, ", "), suffix)
		}
	}
	return "Product Name (e.g. BIG-IP LTM, BIG-IP DNS, BIG-IQ, F5OS)"
}

func promptPriorityField(reader *bufio.Reader, out io.Writer, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema) error {
	var prioItems []SelectItem
	defPrio := ""
	if schema != nil && len(schema.Priorities) > 0 {
		for idx, p := range schema.Priorities {
			id := strconv.Itoa(idx + 1)
			prioItems = append(prioItems, SelectItem{ID: id, Title: p})
			if strings.EqualFold(opts.Priority, p) {
				defPrio = id
			}
		}
	} else {
		prioItems = []SelectItem{
			{ID: "1", Title: "1 - Site Down", Description: "Critical: production network down / business halt"},
			{ID: "2", Title: "2 - Site At Risk", Description: "High: redundant pair failed / imminent outage"},
			{ID: "3", Title: "3 - Performance Degraded", Description: "Medium: degraded throughput / viable workaround"},
			{ID: "4", Title: "4 - General Assistance", Description: "Low: questions / non-urgent config help"},
		}
		defPrio = "4"
		switch opts.Priority {
		case cases.PrioritySiteDown:
			defPrio = "1"
		case cases.PrioritySiteAtRisk:
			defPrio = "2"
		case cases.PriorityPerformanceDegraded:
			defPrio = "3"
		case cases.PriorityGeneralAssistance:
			defPrio = "4"
		}
	}

	prompt := fmt.Sprintf("Select Priority [1-%d]", len(prioItems))
	prioChoice, err := selectNavField(reader, nil, out, "Select Case Priority:", prompt, prioItems, defPrio)
	if err != nil {
		return err
	}

	if schema != nil && len(schema.Priorities) > 0 {
		if idx, aErr := strconv.Atoi(strings.TrimSpace(prioChoice)); aErr == nil && idx >= 1 && idx <= len(schema.Priorities) {
			opts.Priority = schema.Priorities[idx-1]
			return nil
		}
		if canon, ok := schema.HasPriority(prioChoice); ok {
			opts.Priority = canon
			return nil
		}
		if strings.TrimSpace(prioChoice) != "" {
			opts.Priority = prioChoice
		}
		return nil
	}

	switch prioChoice {
	case "1":
		opts.Priority = cases.PrioritySiteDown
	case "2":
		opts.Priority = cases.PrioritySiteAtRisk
	case "3":
		opts.Priority = cases.PriorityPerformanceDegraded
	case "4":
		opts.Priority = cases.PriorityGeneralAssistance
	default:
		if strings.TrimSpace(prioChoice) != "" {
			opts.Priority = prioChoice
		}
	}
	return nil
}

func promptReasonField(reader *bufio.Reader, out io.Writer, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema) error {
	reasons := wizardReasonOptions(schema)
	reasonItems := make([]SelectItem, 0, len(reasons))
	defReason := ""
	for idx, r := range reasons {
		id := strconv.Itoa(idx + 1)
		reasonItems = append(reasonItems, SelectItem{ID: id, Title: r})
		if strings.EqualFold(opts.ReasonForContact, r) {
			defReason = id
		}
	}
	if defReason == "" && schema == nil && len(reasonItems) > 0 {
		defReason = "1"
	}

	prompt := fmt.Sprintf("Select Reason [1-%d]", len(reasonItems))
	choice, err := selectNavField(reader, nil, out, "Select Reason for Contact:", prompt, reasonItems, defReason)
	if err != nil {
		return err
	}
	if idx, aErr := strconv.Atoi(strings.TrimSpace(choice)); aErr == nil && idx >= 1 && idx <= len(reasons) {
		opts.ReasonForContact = reasons[idx-1]
		return nil
	}
	if schema != nil {
		if canon, ok := schema.HasReasonForContact(choice); ok {
			opts.ReasonForContact = canon
			return nil
		}
	}
	if strings.TrimSpace(choice) != "" {
		opts.ReasonForContact = choice
	}
	return nil
}

// editWizardField allows re-editing any individual field without restarting the wizard.
func editWizardField(reader *bufio.Reader, out io.Writer, fieldNum int, opts *CaseWizardOptions) error {
	return editWizardFieldWithSchema(reader, out, fieldNum, opts, nil)
}

func editWizardFieldWithSchema(reader *bufio.Reader, out io.Writer, fieldNum int, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema) error {
	var err error
	switch fieldNum {
	case 1:
		prevFam := opts.ProductFamily
		famDef := opts.ProductFamily
		if schema != nil {
			if canon, ok := schema.HasProductFamily(famDef); ok {
				famDef = canon
			} else {
				famDef = ""
			}
		}
		opts.ProductFamily, err = promptRequiredNavField(reader, out, wizardFamilyPromptLabel(schema), famDef)
		if err == nil && schema != nil {
			if canon, ok := schema.HasProductFamily(opts.ProductFamily); ok {
				opts.ProductFamily = canon
			}
			if !strings.EqualFold(prevFam, opts.ProductFamily) {
				sanitizeDefaultsAgainstSchema(opts, schema)
			}
		}
	case 2:
		prevProd := opts.Product
		prodDef := opts.Product
		if schema != nil {
			if canon, ok := schema.HasProduct(opts.ProductFamily, prodDef); ok {
				prodDef = canon
			} else {
				prodDef = ""
			}
		}
		opts.Product, err = promptRequiredNavField(reader, out, wizardProductPromptLabel(schema, opts.ProductFamily), prodDef)
		if err == nil && schema != nil {
			if canon, ok := schema.HasProduct(opts.ProductFamily, opts.Product); ok {
				opts.Product = canon
			}
			if !strings.EqualFold(prevProd, opts.Product) {
				sanitizeDefaultsAgainstSchema(opts, schema)
			}
		}
	case 3:
		verDef := opts.Version
		if schema != nil && len(schema.VersionsFor(opts.ProductFamily, opts.Product)) > 0 {
			if canon, ok := schema.HasVersion(opts.ProductFamily, opts.Product, verDef); ok {
				verDef = canon
			} else {
				verDef = ""
			}
		}
		opts.Version, err = promptRequiredNavField(reader, out, "Product Version (e.g. 17.5.1)", verDef)
		if err == nil && (strings.EqualFold(opts.ProductFamily, "BIG-IP") || strings.Contains(strings.ToUpper(opts.Product), "BIG-IP")) && !strings.EqualFold(opts.Product, "F5OS") && !strings.EqualFold(opts.Product, "BIG-IQ") {
			lc := bigip.EvaluateLifecycle(opts.Version, opts.Product, time.Now())
			if len(lc.Warnings) > 0 {
				fmt.Fprintln(out)
				for _, w := range lc.Warnings {
					fmt.Fprintf(out, "  ⚠️  [WARNING] %s\n", w)
				}
				if lc.Software.IsEOL && lc.Software.Recommendation != "" {
					fmt.Fprintf(out, "     Recommendation: %s\n", lc.Software.Recommendation)
				}
				fmt.Fprintln(out)
			}
		}
	case 4:
		isSub := strings.EqualFold(opts.ProductFamily, "NGINX") || strings.EqualFold(opts.ProductFamily, "Aspen Mesh")
		if isSub {
			opts.SubscriptionID, err = promptRequiredNavField(reader, out, "Subscription ID (e.g. A-S00038458)", opts.SubscriptionID)
		} else {
			opts.SerialNumber, err = promptRequiredNavField(reader, out, "Serial Number or RegKey (last 7 chars)", opts.SerialNumber)
		}
	case 5:
		err = promptPriorityField(reader, out, opts, schema)
	case 6:
		err = promptReasonField(reader, out, opts, schema)
	case 7:
		opts.Subject, err = promptRequiredNavField(reader, out, "One-Line Problem Summary (Subject)", opts.Subject)
	case 8:
		opts.Description, err = promptMultilineDescription(reader, out, opts.Description)
	case 9:
		opts.ContactEmail, err = promptRequiredNavField(reader, out, "Case Owner Email", opts.ContactEmail)
	case 10:
		methodDef := opts.ContactMethod
		if schema != nil && len(schema.PreferredContactMethods) > 0 {
			if canon, ok := schema.HasContactMethod(methodDef); ok {
				methodDef = canon
			} else {
				methodDef = ""
			}
		}
		opts.ContactMethod, err = promptNavField(reader, out, wizardContactMethodHint(schema), methodDef)
	case 11:
		tzDef := opts.Timezone
		if schema != nil && len(schema.TimeZones) > 0 {
			if canon, ok := schema.HasTimeZone(tzDef); ok {
				tzDef = canon
			} else {
				tzDef = schema.MatchSystemTimeZone(time.Now())
			}
		}
		opts.Timezone, err = promptNavField(reader, out, "Timezone", tzDef)
	case 12:
		opts.Hostname, err = promptNavField(reader, out, "Affected Hostname (optional)", opts.Hostname)
	case 13:
		opts.CustomerTicketNumber, err = promptNavField(reader, out, "Internal Ticket Reference (optional)", opts.CustomerTicketNumber)
	default:
		fmt.Fprintf(out, "Invalid field number %d (must be 1-13)\n", fieldNum)
	}
	if errors.Is(err, ErrWizardBack) {
		return nil
	}
	return err
}

// RunCaseWizard guides the user interactively through creating a support case.
func RunCaseWizard(ctx context.Context, in io.Reader, out io.Writer, client *cases.Client) error {
	reader := bufio.NewReader(in)

	fmt.Fprintln(out, "========================================================================")
	fmt.Fprintln(out, "                     MyF5 Support Case Wizard")
	fmt.Fprintln(out, "========================================================================")
	fmt.Fprintln(out, "This wizard guides you through collecting details and opening a support")
	fmt.Fprintln(out, "case with F5 Support. You will have a chance to dry-run and review")
	fmt.Fprintln(out, "the payload before any live ticket is submitted.")
	fmt.Fprintln(out)

	// Discover live MyF5 payload schema when connected so defaults never suggest unlisted values.
	var schema *cases.CaseMetadataSchema
	if client != nil {
		if meta, err := client.GetMetadata(ctx); err == nil {
			schema = cases.ParseMetadataSchema(meta)
		}
	}

	opts := CaseWizardOptions{
		ProductFamily:    "BIG-IP",
		Product:          "BIG-IP LTM",
		Version:          "17.5.1",
		Priority:         cases.PriorityGeneralAssistance,
		ReasonForContact: "General Problem",
		ContactMethod:    "Email",
		Timezone:         detectSystemTimezone(),
	}
	if schema != nil {
		opts.Timezone = schema.MatchSystemTimeZone(time.Now())
		sanitizeDefaultsAgainstSchema(&opts, schema)
	}

	// Try reading email from cached credentials or profile
	if creds, err := auth.ResolveCredentials("default"); err == nil && creds.ClientID != "" {
		if envEmail := os.Getenv("MYF5_EMAIL"); envEmail != "" {
			opts.ContactEmail = envEmail
		}
	}

	step := 1
	startField := 1
	for step >= 1 && step <= 5 {
		switch step {
		case 1:
			next, err := runStep1AutoDetectionWithSchema(ctx, reader, in, out, &opts, schema)
			if err != nil {
				return err
			}
			step = next
			startField = 1
		case 2:
			next, nextField, err := runStep2Entitlement(reader, out, &opts, schema, startField)
			if err != nil {
				return err
			}
			step = next
			startField = nextField
		case 3:
			next, nextField, err := runStep3Details(reader, out, &opts, schema, startField)
			if err != nil {
				return err
			}
			step = next
			startField = nextField
		case 4:
			next, nextField, err := runStep4Contact(reader, out, &opts, schema, startField)
			if err != nil {
				return err
			}
			step = next
			startField = nextField
		case 5:
			next, err := runStep5Review(ctx, reader, out, client, &opts, schema)
			if err != nil {
				return err
			}
			if next > 0 && next <= 4 {
				step = next
				startField = 1
				continue
			}
			return nil
		}
	}
	return nil
}

// runStep1AutoDetection handles appliance metadata and QKView diagnostic auto-detection.
func runStep1AutoDetection(ctx context.Context, reader *bufio.Reader, out io.Writer, opts *CaseWizardOptions) (int, error) {
	return runStep1AutoDetectionWithSchema(ctx, reader, nil, out, opts, nil)
}

func runStep1AutoDetectionWithSchema(ctx context.Context, reader *bufio.Reader, in io.Reader, out io.Writer, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema) (int, error) {
	fmt.Fprintln(out, "[Step 1/5] Appliance Metadata & Diagnostic Auto-Detection")
	fmt.Fprintln(out, "Auto-detection inspects an appliance or QKView archive to populate:")
	fmt.Fprintln(out, "  - Product Family, Product Name, and Software Version")
	fmt.Fprintln(out, "  - Serial Number or License Registration Key")
	fmt.Fprintln(out, "  - Hostname and provisioned modules")
	fmt.Fprintln(out)
	detectItems := []SelectItem{
		{ID: "1", Title: "Connect to a live appliance (BIG-IP / BIG-IQ / F5OS via REST or SSH)"},
		{ID: "2", Title: "Inspect a local QKView archive (.qkview file)"},
		{ID: "3", Title: "Skip auto-detection (enter details manually)"},
	}
	detectChoice, err := selectNavField(reader, nil, out, "How would you like to proceed?", "Select option [1-3]", detectItems, "3")
	if err != nil {
		if errors.Is(err, ErrWizardBack) {
			return 1, nil
		}
		return 0, err
	}

	switch detectChoice {
	case "1":
		typeItems := []SelectItem{
			{ID: "1", Title: "BIG-IP / BIG-IQ"},
			{ID: "2", Title: "F5OS (rSeries / VELOS)"},
		}
		applianceType, tErr := selectNavField(reader, nil, out, "Select appliance platform:", "Platform [1-2]", typeItems, "1")
		if tErr != nil {
			if errors.Is(tErr, ErrWizardBack) {
				return 2, nil
			}
			return 0, tErr
		}
		isF5OS := applianceType == "2"

		host, hErr := promptNavField(reader, out, "Enter appliance Host or IP", "")
		if hErr != nil {
			if errors.Is(hErr, ErrWizardBack) {
				return 2, nil
			}
			return 0, hErr
		}
		if host != "" {
			defUser := "admin"
			if isF5OS && strings.TrimSpace(os.Getenv("F5OS_USER")) != "" {
				defUser = strings.TrimSpace(os.Getenv("F5OS_USER"))
			}
			user, uErr := promptNavField(reader, out, "Appliance username", defUser)
			if uErr != nil {
				if errors.Is(uErr, ErrWizardBack) {
					return 1, nil
				}
				return 0, uErr
			}

			authItems := []SelectItem{
				{ID: "1", Title: "Password"},
				{ID: "2", Title: "SSH private key"},
			}
			authChoice, aErr := selectNavField(reader, nil, out, "Select authentication method:", "Auth method [1-2]", authItems, "1")
			if aErr != nil {
				if errors.Is(aErr, ErrWizardBack) {
					return 1, nil
				}
				return 0, aErr
			}

			var pwBytes []byte
			var keyPath, knownHosts, tlsPin, caCert, method string
			if authChoice == "2" {
				method = "ssh"
				defKey := os.Getenv("BIGIP_SSH_KEY")
				if isF5OS {
					defKey = os.Getenv("F5OS_KEY")
				}
				rawKey, kErr := promptNavField(reader, out, "SSH private key path", defKey)
				if kErr != nil {
					if errors.Is(kErr, ErrWizardBack) {
						return 1, nil
					}
					return 0, kErr
				}
				keyPath = expandHomePath(rawKey)
				if keyPath != "" {
					if cleanKey, vErr := bigip.ValidateCredentialFilePath(keyPath, "SSH private key"); vErr != nil {
						fmt.Fprintf(out, "[!] Invalid SSH private key path: %v\n\n", vErr)
						return 2, nil
					} else {
						keyPath = cleanKey
					}
				}
				if isF5OS {
					knownHosts = strings.TrimSpace(os.Getenv("F5OS_KNOWN_HOSTS"))
				} else {
					knownHosts = strings.TrimSpace(os.Getenv("BIGIP_KNOWN_HOSTS"))
				}
			} else {
				method = "auto"
				envPW := os.Getenv("BIGIP_PASSWORD")
				if envPW == "" {
					envPW = os.Getenv("BIGIQ_PASSWORD")
				}
				if isF5OS {
					envPW = os.Getenv("F5OS_PASSWORD")
				}
				enteredPW, pErr := promptWizardSecret(reader, in, out, fmt.Sprintf("Password for %s@%s", user, host), envPW != "")
				if pErr != nil {
					return 0, pErr
				}
				if len(enteredPW) > 0 {
					pwBytes = enteredPW
				} else if envPW != "" {
					pwBytes = []byte(envPW)
				}
				defer auth.ZeroBytes(pwBytes)

				if isF5OS {
					caCert = strings.TrimSpace(os.Getenv("F5OS_CA_CERT"))
					defPin := strings.TrimSpace(os.Getenv("F5OS_TLS_PIN"))
					pinVal, pinErr := promptNavField(reader, out, "F5OS TLS SHA-256 pin (optional, Enter to use system CA / F5OS_CA_CERT)", defPin)
					if pinErr != nil && !errors.Is(pinErr, ErrWizardBack) {
						return 0, pinErr
					}
					tlsPin = strings.TrimSpace(pinVal)
				}
			}

			fmt.Fprintf(out, "Connecting to %s to extract system metadata...\n", host)
			if isF5OS {
				info, fErr := wizardFetchF5OSInfo(ctx, host, user, pwBytes, keyPath, knownHosts, tlsPin, caCert, method, false)
				if fErr != nil {
					fmt.Fprintf(out, "[!] Failed to extract F5OS appliance details: %v\n\n", fErr)
				} else if info != nil {
					applyF5OSSystemInfoToWizard(info, opts, schema)
					fmt.Fprintln(out, "\n✓ Successfully extracted F5OS appliance details:")
					fmt.Fprintf(out, "  Role           : %s\n", info.Role)
					fmt.Fprintf(out, "  Product Family : %s\n", opts.ProductFamily)
					fmt.Fprintf(out, "  Product        : %s\n", opts.Product)
					fmt.Fprintf(out, "  Version        : %s\n", opts.Version)
					fmt.Fprintf(out, "  Serial Number  : %s\n", opts.SerialNumber)
					if opts.Hostname != "" {
						fmt.Fprintf(out, "  Hostname       : %s\n", opts.Hostname)
					}
					fmt.Fprintln(out)
				}
			} else {
				info, bErr := wizardFetchBIGIPInfo(ctx, host, user, pwBytes, keyPath, knownHosts, method)
				if bErr != nil {
					fmt.Fprintf(out, "[!] Failed to extract appliance details: %v\n\n", bErr)
				} else if info != nil {
					applyBIGIPSystemInfoToWizard(info, opts, schema)
					fmt.Fprintln(out, "\n✓ Successfully extracted appliance details:")
					fmt.Fprintf(out, "  Product Family : %s\n", opts.ProductFamily)
					fmt.Fprintf(out, "  Product        : %s\n", opts.Product)
					fmt.Fprintf(out, "  Version        : %s\n", opts.Version)
					fmt.Fprintf(out, "  Serial Number  : %s\n", opts.SerialNumber)
					if opts.Hostname != "" {
						fmt.Fprintf(out, "  Hostname       : %s\n", opts.Hostname)
					}
					if info.Lifecycle == nil {
						info.EvaluateLifecycle(time.Now())
					}
					if info.Lifecycle != nil && len(info.Lifecycle.Warnings) > 0 {
						fmt.Fprintln(out, "\n  ⚠️  Lifecycle & Support Warnings:")
						for _, w := range info.Lifecycle.Warnings {
							fmt.Fprintf(out, "     - %s\n", w)
						}
						if info.Lifecycle.Software.Recommendation != "" && info.Lifecycle.Software.Warning != "" {
							fmt.Fprintf(out, "     - Software Rec: %s\n", info.Lifecycle.Software.Recommendation)
						}
					}
					fmt.Fprintln(out)

					if haErr := promptWizardHAPeers(ctx, reader, out, host, user, pwBytes, opts); haErr != nil {
						if errors.Is(haErr, ErrWizardBack) {
							// Re-run Step 1 so the operator can change the host.
							return 1, nil
						}
						return 0, haErr
					}
				}
			}
		}
	case "2":
		qkviewPath, err := promptNavField(reader, out, "Enter path to .qkview file", "")
		if err == nil && qkviewPath != "" {
			info, qkErr := bigip.InspectQKView(expandHomePath(qkviewPath))
			if qkErr != nil {
				fmt.Fprintf(out, "[!] Failed to inspect QKView: %v\n", qkErr)
			} else {
				applyBIGIPSystemInfoToWizard(info, opts, schema)
				fmt.Fprintln(out, "\n✓ Successfully extracted QKView diagnostic details:")
				fmt.Fprintf(out, "  Product Family : %s\n", opts.ProductFamily)
				fmt.Fprintf(out, "  Product        : %s\n", opts.Product)
				fmt.Fprintf(out, "  Version        : %s\n", opts.Version)
				fmt.Fprintf(out, "  Serial Number  : %s\n", opts.SerialNumber)
				if opts.Hostname != "" {
					fmt.Fprintf(out, "  Hostname       : %s\n", opts.Hostname)
				}
				if info.Lifecycle == nil {
					info.EvaluateLifecycle(time.Now())
				}
				if info.Lifecycle != nil && len(info.Lifecycle.Warnings) > 0 {
					fmt.Fprintln(out, "\n  ⚠️  Lifecycle & Support Warnings:")
					for _, w := range info.Lifecycle.Warnings {
						fmt.Fprintf(out, "     - %s\n", w)
					}
					if info.Lifecycle.Software.Recommendation != "" && info.Lifecycle.Software.Warning != "" {
						fmt.Fprintf(out, "     - Software Rec: %s\n", info.Lifecycle.Software.Recommendation)
					}
				}
				fmt.Fprintln(out)
			}
		}
	}
	return 2, nil
}

// runStep2Entitlement prompts for product identity and entitlement identifiers.
func runStep2Entitlement(reader *bufio.Reader, out io.Writer, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema, startField int) (int, int, error) {
	fmt.Fprintln(out, "[Step 2/5] Product & Entitlement Details")
	fmt.Fprintln(out, "  (Type ':b' at any prompt to go back to previous field)")

	field := startField
	if field < 1 || field > 4 {
		field = 1
	}
	for field <= 4 {
		var err error
		switch field {
		case 1:
			prevFam := opts.ProductFamily
			famDef := opts.ProductFamily
			if schema != nil && len(schema.ProductFamilies) > 0 {
				if canon, ok := schema.HasProductFamily(famDef); ok {
					famDef = canon
				} else {
					famDef = ""
				}
			}
			opts.ProductFamily, err = promptRequiredNavField(reader, out, wizardFamilyPromptLabel(schema), famDef)
			if errors.Is(err, ErrWizardBack) {
				return 1, 1, nil // go back to Step 1
			}
			if err != nil {
				return 0, 0, err
			}
			if schema != nil {
				if canon, ok := schema.HasProductFamily(opts.ProductFamily); ok {
					opts.ProductFamily = canon
				}
				if !strings.EqualFold(prevFam, opts.ProductFamily) {
					if _, ok := schema.HasProduct(opts.ProductFamily, opts.Product); !ok {
						opts.Product = ""
						opts.Version = ""
					}
				}
			}
			field = 2
		case 2:
			prevProd := opts.Product
			prodDef := opts.Product
			if schema != nil {
				if len(schema.ProductsFor(opts.ProductFamily)) > 0 {
					if canon, ok := schema.HasProduct(opts.ProductFamily, prodDef); ok {
						prodDef = canon
					} else {
						prodDef = ""
					}
				} else if len(schema.ProductFamilies) > 0 {
					prodDef = ""
				}
			}
			opts.Product, err = promptRequiredNavField(reader, out, wizardProductPromptLabel(schema, opts.ProductFamily), prodDef)
			if errors.Is(err, ErrWizardBack) {
				field = 1 // go back to Product Family
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			if schema != nil {
				if canon, ok := schema.HasProduct(opts.ProductFamily, opts.Product); ok {
					opts.Product = canon
				}
				if !strings.EqualFold(prevProd, opts.Product) {
					if _, ok := schema.HasVersion(opts.ProductFamily, opts.Product, opts.Version); !ok {
						opts.Version = ""
					}
				}
			}
			field = 3
		case 3:
			verDef := opts.Version
			if schema != nil {
				vers := schema.VersionsFor(opts.ProductFamily, opts.Product)
				if len(vers) > 0 {
					if canon, ok := schema.HasVersion(opts.ProductFamily, opts.Product, verDef); ok {
						verDef = canon
					} else {
						verDef = ""
					}
				} else if len(schema.ProductFamilies) > 0 {
					verDef = ""
				}
			}
			opts.Version, err = promptRequiredNavField(reader, out, "Product Version (e.g. 17.5.1)", verDef)
			if errors.Is(err, ErrWizardBack) {
				field = 2 // go back to Product Name
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			if (strings.EqualFold(opts.ProductFamily, "BIG-IP") || strings.Contains(strings.ToUpper(opts.Product), "BIG-IP")) && !strings.EqualFold(opts.Product, "F5OS") && !strings.EqualFold(opts.Product, "BIG-IQ") {
				lc := bigip.EvaluateLifecycle(opts.Version, opts.Product, time.Now())
				if len(lc.Warnings) > 0 {
					fmt.Fprintln(out)
					for _, w := range lc.Warnings {
						fmt.Fprintf(out, "  ⚠️  [WARNING] %s\n", w)
					}
					if lc.Software.IsEOL && lc.Software.Recommendation != "" {
						fmt.Fprintf(out, "     Recommendation: %s\n", lc.Software.Recommendation)
					}
					fmt.Fprintln(out)
				}
			}
			field = 4
		case 4:
			isSubscription := strings.EqualFold(opts.ProductFamily, "NGINX") || strings.EqualFold(opts.ProductFamily, "Aspen Mesh")
			if isSubscription {
				opts.SubscriptionID, err = promptRequiredNavField(reader, out, "Subscription ID (e.g. A-S00038458)", opts.SubscriptionID)
			} else {
				opts.SerialNumber, err = promptRequiredNavField(reader, out, "Serial Number or RegKey (last 7 chars)", opts.SerialNumber)
			}
			if errors.Is(err, ErrWizardBack) {
				field = 3 // go back to Version
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			field = 5 // complete Step 2
		}
	}
	fmt.Fprintln(out)
	return 3, 1, nil
}

// runStep3Details prompts for priority, reason for contact, subject, and detailed description.
func runStep3Details(reader *bufio.Reader, out io.Writer, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema, startField int) (int, int, error) {
	fmt.Fprintln(out, "[Step 3/5] Issue Priority & Problem Description")
	fmt.Fprintln(out, "  (Type ':b' at any prompt to go back to previous field)")

	field := startField
	if field < 1 || field > 4 {
		field = 1
	}
	for field <= 4 {
		switch field {
		case 1:
			err := promptPriorityField(reader, out, opts, schema)
			if errors.Is(err, ErrWizardBack) {
				return 2, 4, nil // go back to Step 2, field 4 (Entitlement)
			}
			if err != nil {
				return 0, 0, err
			}
			field = 2
		case 2:
			err := promptReasonField(reader, out, opts, schema)
			if errors.Is(err, ErrWizardBack) {
				field = 1 // go back to Priority
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			field = 3
		case 3:
			var err error
			opts.Subject, err = promptRequiredNavField(reader, out, "One-Line Problem Summary (Subject)", opts.Subject)
			if errors.Is(err, ErrWizardBack) {
				field = 2 // go back to Reason
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			field = 4
		case 4:
			descDef := opts.Description
			if descDef == "" {
				descDef = opts.Subject
			}
			var err error
			opts.Description, err = promptMultilineDescription(reader, out, descDef)
			if errors.Is(err, ErrWizardBack) {
				field = 3 // go back to Subject
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			if opts.Description == "" {
				opts.Description = opts.Subject
			}
			field = 5 // complete Step 3
		}
	}
	fmt.Fprintln(out)
	return 4, 1, nil
}

// runStep4Contact prompts for contact details and environment metadata.
func runStep4Contact(reader *bufio.Reader, out io.Writer, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema, startField int) (int, int, error) {
	fmt.Fprintln(out, "[Step 4/5] Contact & Environmental Information")
	fmt.Fprintln(out, "  (Type ':b' at any prompt to go back to previous field)")

	field := startField
	if field < 1 || field > 5 {
		field = 1
	}
	for field <= 5 {
		var err error
		switch field {
		case 1:
			opts.ContactEmail, err = promptRequiredNavField(reader, out, "Case Owner Email", opts.ContactEmail)
			if errors.Is(err, ErrWizardBack) {
				return 3, 4, nil // go back to Step 3 Description!
			}
			if err != nil {
				return 0, 0, err
			}
			field = 2
		case 2:
			methodDef := opts.ContactMethod
			if schema != nil && len(schema.PreferredContactMethods) > 0 {
				if canon, ok := schema.HasContactMethod(methodDef); ok {
					methodDef = canon
				} else {
					methodDef = ""
				}
			}
			opts.ContactMethod, err = promptRequiredNavField(reader, out, wizardContactMethodHint(schema), methodDef)
			if errors.Is(err, ErrWizardBack) {
				field = 1 // go back to Email
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			field = 3
		case 3:
			tzDef := opts.Timezone
			if schema != nil && len(schema.TimeZones) > 0 {
				if canon, ok := schema.HasTimeZone(tzDef); ok {
					tzDef = canon
				} else {
					tzDef = schema.MatchSystemTimeZone(time.Now())
				}
			}
			opts.Timezone, err = promptRequiredNavField(reader, out, "Timezone", tzDef)
			if errors.Is(err, ErrWizardBack) {
				field = 2 // go back to Contact Method
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			field = 4
		case 4:
			opts.Hostname, err = promptNavField(reader, out, "Affected Hostname (optional)", opts.Hostname)
			if errors.Is(err, ErrWizardBack) {
				field = 3 // go back to Timezone
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			field = 5
		case 5:
			opts.CustomerTicketNumber, err = promptNavField(reader, out, "Internal Ticket Reference (optional)", opts.CustomerTicketNumber)
			if errors.Is(err, ErrWizardBack) {
				field = 4 // go back to Hostname
				continue
			}
			if err != nil {
				return 0, 0, err
			}
			field = 6 // complete Step 4
		}
	}
	fmt.Fprintln(out)
	return 5, 1, nil
}

// runStep5Review presents payload review, dry-run safety gates, field re-editing, and submission.
func runStep5Review(ctx context.Context, reader *bufio.Reader, out io.Writer, client *cases.Client, opts *CaseWizardOptions, schema *cases.CaseMetadataSchema) (int, error) {
	for {
		isSubscription := strings.EqualFold(opts.ProductFamily, "NGINX") || strings.EqualFold(opts.ProductFamily, "Aspen Mesh")

		// Construct API payload
		payload := map[string]interface{}{
			"productFamily":          opts.ProductFamily,
			"product":                opts.Product,
			"version":                opts.Version,
			"subject":                opts.Subject,
			"description":            opts.Description,
			"priority":               opts.Priority,
			"reasonForContact":       opts.ReasonForContact,
			"caseOwnerEmail":         opts.ContactEmail,
			"preferredContactMethod": opts.ContactMethod,
			"timezone":               opts.Timezone,
		}

		if isSubscription {
			payload["subscriptionId"] = opts.SubscriptionID
		} else {
			payload["serialNumber"] = opts.SerialNumber
		}
		if opts.Hostname != "" {
			payload["hostName"] = opts.Hostname
		}
		if opts.CustomerTicketNumber != "" {
			payload["customerTicketNumber"] = opts.CustomerTicketNumber
		}

		fmt.Fprintln(out, "========================================================================")
		fmt.Fprintln(out, "                      Case Review & Confirmation")
		fmt.Fprintln(out, "========================================================================")
		fmt.Fprintf(out, "  [1]  Product Family  : %s\n", opts.ProductFamily)
		fmt.Fprintf(out, "  [2]  Product         : %s\n", opts.Product)
		fmt.Fprintf(out, "  [3]  Version         : %s\n", opts.Version)
		if isSubscription {
			fmt.Fprintf(out, "  [4]  Subscription ID : %s\n", opts.SubscriptionID)
		} else {
			fmt.Fprintf(out, "  [4]  Serial Number   : %s\n", opts.SerialNumber)
		}
		fmt.Fprintf(out, "  [5]  Priority        : %s\n", opts.Priority)
		fmt.Fprintf(out, "  [6]  Reason          : %s\n", opts.ReasonForContact)
		fmt.Fprintf(out, "  [7]  Subject         : %s\n", opts.Subject)

		descLines := strings.Split(opts.Description, "\n")
		descPreview := descLines[0]
		if len(descPreview) > 50 {
			descPreview = descPreview[:47] + "..."
		}
		if len(descLines) > 1 {
			fmt.Fprintf(out, "  [8]  Description     : %s (%d lines, type 'p' to preview all)\n", descPreview, len(descLines))
		} else {
			fmt.Fprintf(out, "  [8]  Description     : %s\n", descPreview)
		}

		fmt.Fprintf(out, "  [9]  Owner Email     : %s\n", opts.ContactEmail)
		fmt.Fprintf(out, "  [10] Contact Method  : %s\n", opts.ContactMethod)
		fmt.Fprintf(out, "  [11] Timezone        : %s\n", opts.Timezone)
		if opts.Hostname != "" {
			fmt.Fprintf(out, "  [12] Hostname        : %s\n", opts.Hostname)
		} else {
			fmt.Fprintf(out, "  [12] Hostname        : (none)\n")
		}
		if opts.CustomerTicketNumber != "" {
			fmt.Fprintf(out, "  [13] Ticket Ref      : %s\n", opts.CustomerTicketNumber)
		} else {
			fmt.Fprintf(out, "  [13] Ticket Ref      : (none)\n")
		}
		fmt.Fprintln(out, "========================================================================")
		if (strings.EqualFold(opts.ProductFamily, "BIG-IP") || strings.Contains(strings.ToUpper(opts.Product), "BIG-IP")) && !strings.EqualFold(opts.Product, "F5OS") && !strings.EqualFold(opts.Product, "BIG-IQ") {
			lc := bigip.EvaluateLifecycle(opts.Version, opts.Product, time.Now())
			if len(lc.Warnings) > 0 {
				fmt.Fprintln(out, "⚠️  LIFECYCLE WARNING:")
				for _, w := range lc.Warnings {
					fmt.Fprintf(out, "  - %s\n", w)
				}
				if lc.Software.IsEOL && lc.Software.Recommendation != "" {
					fmt.Fprintf(out, "  - Recommendation: %s\n", lc.Software.Recommendation)
				}
				fmt.Fprintln(out, "  Note: F5 Support may provide limited assistance for EOL releases.")
				fmt.Fprintln(out, "========================================================================")
			}
		}
		fmt.Fprintln(out)
		fmt.Fprintln(out, "SAFETY NOTICE:")
		fmt.Fprintln(out, "  Submitting this case will immediately create a real, visible support")
		fmt.Fprintln(out, "  ticket with F5 Support under your corporate company account.")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Available actions:")
		fmt.Fprintln(out, "  [d] Dry Run   - Validate payload against MyF5 requirements (Safe, Recommended)")
		fmt.Fprintln(out, "  [s] Submit    - Submit live case to F5 Support")
		fmt.Fprintln(out, "  [e] Edit      - Edit a field (or type field number 1-13)")
		fmt.Fprintln(out, "  [p] Preview   - Preview full Description text")
		fmt.Fprintln(out, "  [c] Cancel    - Abort without submitting (Default)")

		action, err := promptWithDefault(reader, out, "Action [d/s/e/p/C]", "c")
		if err != nil {
			return 0, err
		}

		action = strings.ToLower(strings.TrimSpace(action))

		if action == "b" || action == ":b" || action == "back" || action == ":back" {
			return 4, nil // return to Step 4
		}

		// If user typed a direct field number 1-13
		if num, aErr := strconv.Atoi(action); aErr == nil && num >= 1 && num <= 13 {
			if editErr := editWizardFieldWithSchema(reader, out, num, opts, schema); editErr != nil {
				return 0, editErr
			}
			continue
		}

		if action == "p" || action == "preview" {
			fmt.Fprintln(out, "\n------------------- Full Description -------------------")
			fmt.Fprintln(out, opts.Description)
			fmt.Fprintln(out, "--------------------------------------------------------")
			promptWithDefault(reader, out, "Press Enter to return to review", "")
			continue
		}

		if action == "e" || action == "edit" {
			fieldStr, pErr := promptWithDefault(reader, out, "Select field to edit [1-13, or 'b' for back]", "b")
			if pErr != nil {
				return 0, pErr
			}
			if num, aErr := strconv.Atoi(strings.TrimSpace(fieldStr)); aErr == nil && num >= 1 && num <= 13 {
				if editErr := editWizardFieldWithSchema(reader, out, num, opts, schema); editErr != nil {
					return 0, editErr
				}
			}
			continue
		}

		if action == "d" || action == "dry" || action == "dry-run" {
			fmt.Fprintln(out, "\nExecuting Dry Run validation...")
			jsonBytes, _ := json.MarshalIndent(payload, "", "  ")
			fmt.Fprintln(out, string(jsonBytes))

			// Check required fields locally
			required := cases.RequiredCreateFields()
			required = append(required, cases.EntitlementFieldFor(opts.ProductFamily))
			var missing []string
			for _, f := range required {
				if v, ok := payload[f].(string); !ok || strings.TrimSpace(v) == "" {
					missing = append(missing, f)
				}
			}

			if len(missing) > 0 {
				fmt.Fprintf(out, "\n[ERROR] Incomplete payload: missing required fields: %s\n", strings.Join(missing, ", "))
				return 0, fmt.Errorf("missing required fields: %s", strings.Join(missing, ", "))
			}

			if schema != nil {
				if schemaErrs := schema.ValidatePayload(payload); len(schemaErrs) > 0 {
					fmt.Fprintln(out, "\n[WARNING] Payload values do not match discovered MyF5 schema:")
					for _, se := range schemaErrs {
						fmt.Fprintf(out, "  - %s\n", se)
					}
				}
			}

			fmt.Fprintln(out, "\n✓ All required fields present and valid.")
			confirm, _ := promptWithDefault(reader, out, "Would you like to submit this case now to F5 Support? [y/N]", "n")
			if !strings.EqualFold(confirm, "y") && !strings.EqualFold(confirm, "yes") {
				fmt.Fprintln(out, "Dry run complete. No case was created.")
				return 0, nil
			}
			action = "s"
		}

		if action == "s" || action == "submit" {
			if client == nil {
				fmt.Fprintln(out, "[DRY RUN] Wizard finished in offline test mode; skipping remote API call.")
				return 0, nil
			}
			fmt.Fprintln(out, "\nSubmitting case to MyF5 Support...")
			resp, err := client.CreateCase(ctx, payload)
			if err != nil {
				var missingErr *cases.ErrMissingCreateFields
				if errors.As(err, &missingErr) {
					return 0, fmt.Errorf("missing required fields: %w", err)
				}
				return 0, fmt.Errorf("failed to create case: %w", err)
			}
			if resp.IsError {
				msg := resp.Message
				if msg == "" {
					msg = "API reported an error without a message"
				}
				return 0, fmt.Errorf("F5 Support API error: %s", msg)
			}

			fmt.Fprintln(out, "\n========================================================================")
			if resp.Data.CaseNumber != "" {
				fmt.Fprintf(out, "✓ Support Case Created Successfully: %s\n", resp.Data.CaseNumber)
			} else {
				fmt.Fprintln(out, "✓ Support Case Created (no case number returned by API)")
			}
			fmt.Fprintln(out, "========================================================================")
			if resp.Data.CaseNumber != "" {
				fmt.Fprintf(out, "View status  : myf5 cases get %s\n", resp.Data.CaseNumber)
				fmt.Fprintf(out, "Add comment  : myf5 cases comment %s \"notes\"\n", resp.Data.CaseNumber)
			}
			return 0, nil
		}

		fmt.Fprintln(out, "Case creation cancelled. No case was created.")
		return 0, nil
	}
}
