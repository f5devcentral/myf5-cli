package bigip

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"myf5-cli/pkg/client"
)

// SystemInfo encapsulates appliance identification, hardware metadata, and licensing.
type SystemInfo struct {
	ChassisSerialNumber string            `json:"chassisSerialNumber,omitempty"`
	RegistrationKey     string            `json:"registrationKey,omitempty"`
	Platform            string            `json:"platform,omitempty"`
	Product             string            `json:"product,omitempty"`
	Version             string            `json:"version,omitempty"`
	Build               string            `json:"build,omitempty"`
	Edition             string            `json:"edition,omitempty"`
	Hostname            string            `json:"hostname,omitempty"`
	BaseMac             string            `json:"baseMac,omitempty"`
	ProvisionedModules  map[string]string `json:"provisionedModules,omitempty"`
	CaseAttributes      map[string]string `json:"caseAttributes,omitempty"`
	Source              string            `json:"source,omitempty"`
	Lifecycle           *LifecycleInfo    `json:"lifecycle,omitempty"`
}

func isInternalModule(mod string) bool {
	m := strings.ToLower(strings.TrimSpace(mod))
	return m == "" || m == "mgmt" || m == "tmm" || m == "host" || m == "internal" || m == "none"
}

func isPlaceholderValue(val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	return v == "" || v == "-" || v == "--" || v == "none" || v == "n/a" || v == "null"
}

// PreferredSerialNumber returns the primary identifier required for support cases and entitlements.
// It prioritizes the Chassis Serial Number (e.g., hardware serial or VE UUID), falling back
// to the License Registration Key.
func (s *SystemInfo) PreferredSerialNumber() string {
	if s == nil {
		return ""
	}
	if s.ChassisSerialNumber != "" {
		return s.ChassisSerialNumber
	}
	return s.RegistrationKey
}

// ApplianceKind returns "BIG-IQ" if the appliance is detected as BIG-IQ, or "BIG-IP" otherwise.
func (s *SystemInfo) ApplianceKind() string {
	if s.IsBIGIQ() {
		return "BIG-IQ"
	}
	return "BIG-IP"
}

// IsBIGIQ returns true if the appliance is a BIG-IQ Centralized Management system.
func (s *SystemInfo) IsBIGIQ() bool {
	if s == nil {
		return false
	}
	if strings.Contains(strings.ToUpper(s.Product), "BIG-IQ") {
		return true
	}
	if lvl, ok := s.ProvisionedModules["biq"]; ok && lvl != "" && lvl != "none" {
		return true
	}
	return false
}

// PopulateCaseAttributes computes and stores standard attributes for F5 Support Case creation.
func (s *SystemInfo) PopulateCaseAttributes() {
	if s == nil {
		return
	}
	isBigIQ := s.IsBIGIQ()
	family := "BIG-IP"
	if isBigIQ {
		family = "BIG-IQ"
	}

	attrs := map[string]string{
		"productFamily": family,
		"serialNumber":  s.PreferredSerialNumber(),
		"version":       s.Version,
		"hostName":      s.Hostname,
	}

	product := "BIG-IP"
	if isBigIQ {
		product = "BIG-IQ Centralized Management"
	} else if len(s.ProvisionedModules) > 0 {
		var active []string
		for mod, level := range s.ProvisionedModules {
			if level != "none" && level != "" && !isInternalModule(mod) {
				active = append(active, strings.ToUpper(mod))
			}
		}
		sort.Strings(active)
		if len(active) > 0 {
			product = "BIG-IP " + strings.Join(active, "/")
		}
	} else if s.Product != "" {
		product = s.Product
	}
	attrs["product"] = product

	cloud := ""
	if rec, ok := LookupPlatform(s.Platform); ok {
		switch rec.Code {
		case "Z100", "Z100A":
			cloud = "AWS"
		}
	}
	if cloud == "" {
		if strings.Contains(s.Hostname, ".ec2.internal") || strings.Contains(s.Hostname, ".compute.internal") || s.Platform == "Z100" {
			cloud = "AWS"
		} else if strings.Contains(s.Hostname, "azure") || strings.Contains(s.Hostname, "trafficmanager.net") {
			cloud = "Azure"
		} else if strings.Contains(s.Hostname, "google") || strings.Contains(s.Hostname, "gce") {
			cloud = "Google"
		}
	}
	if cloud != "" {
		attrs["cloudProvider"] = cloud
	}

	s.CaseAttributes = attrs
}

// Summary returns a human-readable multi-line representation of the appliance info.
func (s *SystemInfo) Summary() string {
	if s == nil {
		return "No system information available."
	}
	var b strings.Builder
	b.WriteString("Appliance Information:\n")
	if s.Product != "" {
		b.WriteString(fmt.Sprintf("  Product:            %s\n", s.Product))
	}
	if s.Version != "" {
		ver := s.Version
		if s.Build != "" {
			ver += fmt.Sprintf(" Build %s", s.Build)
		}
		if s.Edition != "" {
			ver += fmt.Sprintf(" (%s)", s.Edition)
		}
		b.WriteString(fmt.Sprintf("  Version:            %s\n", ver))
	}
	if s.Platform != "" {
		platDisplay := s.Platform
		if rec, ok := LookupPlatform(s.Platform); ok && rec.Model != "" {
			model := rec.Model
			if s.IsBIGIQ() && strings.HasPrefix(model, "BIG-IP Virtual Edition") {
				model = strings.Replace(model, "BIG-IP Virtual Edition", "BIG-IQ Virtual Edition", 1)
			}
			if !strings.Contains(s.Platform, model) && s.Platform != model {
				platDisplay = fmt.Sprintf("%s (%s)", s.Platform, model)
			}
		}
		b.WriteString(fmt.Sprintf("  Platform:           %s\n", platDisplay))
	}
	if s.ChassisSerialNumber != "" {
		b.WriteString(fmt.Sprintf("  Chassis Serial:     %s\n", s.ChassisSerialNumber))
	}
	if s.RegistrationKey != "" {
		b.WriteString(fmt.Sprintf("  Registration Key:   %s\n", s.RegistrationKey))
	}
	if s.BaseMac != "" {
		b.WriteString(fmt.Sprintf("  Base MAC:           %s\n", s.BaseMac))
	}
	if s.Hostname != "" {
		b.WriteString(fmt.Sprintf("  Hostname:           %s\n", s.Hostname))
	}
	if len(s.ProvisionedModules) > 0 {
		var mods []string
		for k, v := range s.ProvisionedModules {
			if v != "" && v != "none" {
				mods = append(mods, fmt.Sprintf("%s (%s)", k, v))
			}
		}
		sort.Strings(mods)
		if len(mods) > 0 {
			b.WriteString(fmt.Sprintf("  Provisioned:        %s\n", strings.Join(mods, ", ")))
		}
	}
	if s.Source != "" {
		b.WriteString(fmt.Sprintf("  Source:             %s\n", s.Source))
	}
	if len(s.CaseAttributes) > 0 {
		b.WriteString("\nCase Creation Attributes (F5 Support):\n")
		var keys []string
		for k := range s.CaseAttributes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(fmt.Sprintf("  %-18s: %s\n", k, s.CaseAttributes[k]))
		}
	}
	if s.Lifecycle == nil && (s.Version != "" || s.Platform != "") {
		s.EvaluateLifecycle(time.Now())
	}
	if s.Lifecycle != nil {
		if len(s.Lifecycle.Warnings) > 0 {
			b.WriteString("\nLifecycle & Support Warnings:\n")
			for _, w := range s.Lifecycle.Warnings {
				b.WriteString(fmt.Sprintf("  ⚠️  [WARNING] %s\n", w))
			}
			if s.Lifecycle.Software.Recommendation != "" && s.Lifecycle.Software.Warning != "" {
				b.WriteString(fmt.Sprintf("     Software Rec:      %s\n", s.Lifecycle.Software.Recommendation))
			}
		} else {
			b.WriteString("\nLifecycle & Support Status:\n")
			if s.Lifecycle.Software.Status != StatusUnknown && s.Lifecycle.Software.Status != "" {
				b.WriteString(fmt.Sprintf("  Software (%-9s): %s (%s)\n", s.Lifecycle.Software.Version, s.Lifecycle.Software.Status, s.Lifecycle.Software.Recommendation))
			}
			if s.Lifecycle.Hardware.Status != StatusUnknown && s.Lifecycle.Hardware.Status != "" {
				fam := s.Lifecycle.Hardware.Family
				if fam == "" {
					fam = s.Lifecycle.Hardware.Platform
				}
				b.WriteString(fmt.Sprintf("  Hardware (%-9s): %s\n", fam, s.Lifecycle.Hardware.Status))
			}
		}
	}
	return b.String()
}

// InspectQKView inspects a local .qkview archive and extracts system, hardware, and licensing metadata.
func InspectQKView(filePath string) (*SystemInfo, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open qkview file: %w", err)
	}
	defer f.Close()

	info, err := InspectQKViewReader(f)
	if err != nil {
		return nil, err
	}
	info.Source = fmt.Sprintf("qkview archive: %s", filePath)
	return info, nil
}

// InspectQKViewReader parses a gzip-compressed tar stream from a QKView archive.
func InspectQKViewReader(r io.Reader) (*SystemInfo, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize gzip reader: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	info := &SystemInfo{}

	chassisRe := regexp.MustCompile(`<bigip_chassis_serial_num>([^<]*)</bigip_chassis_serial_num>`)
	platformRe := regexp.MustCompile(`<platform>([^<]*)</platform>`)
	productRe := regexp.MustCompile(`<product>([^<]*)</product>`)
	mcpRegKeyRe := regexp.MustCompile(`<registration_key>([^<]*)</registration_key>`)
	licenseFileRegKeyRe := regexp.MustCompile(`(?i)Registration Key\s*:\s*([A-Z0-9-]+)`)
	licenseFileSerialRe := regexp.MustCompile(`(?i)Serial Number\s*:\s*([A-Za-z0-9-]+)`)
	hostnameRe := regexp.MustCompile(`(?m)^\s*hostname\s+([^\s;]+)`)

	const maxTarEntries = 50000
	var tarEntries int
	newLimitedScanner := func(r io.Reader) *bufio.Scanner {
		s := bufio.NewScanner(io.LimitReader(r, 10*1024*1024))
		s.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		return s
	}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar read error: %w", err)
		}
		tarEntries++
		if tarEntries > maxTarEntries {
			return nil, fmt.Errorf("qkview archive exceeds maximum allowed tar entries (%d)", maxTarEntries)
		}

		name := strings.TrimPrefix(hdr.Name, "./")
		switch {
		case name == "VERSION.LTM" || name == "VERSION":
			scanner := newLimitedScanner(tr)
			for scanner.Scan() {
				line := scanner.Text()
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					k := strings.TrimSpace(parts[0])
					v := strings.TrimSpace(parts[1])
					switch k {
					case "Product":
						if v != "" && (info.Product == "" || strings.EqualFold(info.Product, "Virtual Edition")) {
							info.Product = v
						}
					case "Version":
						info.Version = v
					case "Build":
						info.Build = v
					case "Edition":
						info.Edition = v
					}
				}
			}

		case name == "PLATFORM":
			scanner := newLimitedScanner(tr)
			for scanner.Scan() {
				line := scanner.Text()
				parts := strings.SplitN(line, "=", 2)
				if len(parts) == 2 && strings.TrimSpace(parts[0]) == "platform" && info.Platform == "" {
					info.Platform = strings.TrimSpace(parts[1])
				}
			}

		case name == "HWINFO":
			scanner := newLimitedScanner(tr)
			for scanner.Scan() {
				line := scanner.Text()
				parts := strings.SplitN(line, "=", 2)
				if len(parts) == 2 && strings.TrimSpace(parts[0]) == "basemac" && info.BaseMac == "" {
					info.BaseMac = strings.TrimSpace(parts[1])
				}
			}

		case strings.HasSuffix(name, "config/bigip.license"):
			scanner := newLimitedScanner(tr)
			for scanner.Scan() {
				line := scanner.Text()
				if m := licenseFileRegKeyRe.FindStringSubmatch(line); len(m) > 1 && info.RegistrationKey == "" && !isPlaceholderValue(m[1]) {
					info.RegistrationKey = strings.TrimSpace(m[1])
				}
				if m := licenseFileSerialRe.FindStringSubmatch(line); len(m) > 1 && info.ChassisSerialNumber == "" {
					info.ChassisSerialNumber = strings.TrimSpace(m[1])
				}
			}

		case strings.HasSuffix(name, "config/bigip_base.conf"):
			scanner := newLimitedScanner(tr)
			for scanner.Scan() {
				line := scanner.Text()
				if m := hostnameRe.FindStringSubmatch(line); len(m) > 1 && info.Hostname == "" {
					info.Hostname = strings.TrimSpace(m[1])
				}
			}

		case strings.HasSuffix(name, "var/prompt/hostname"):
			scanner := newLimitedScanner(tr)
			if scanner.Scan() {
				val := strings.TrimSpace(scanner.Text())
				if val != "" && info.Hostname == "" {
					info.Hostname = val
				}
			}

		case strings.HasSuffix(name, "bigip_sys.conf"):
			scanner := newLimitedScanner(tr)
			curMod := ""
			provisionRe := regexp.MustCompile(`(?i)(?:sys\s+)?provision\s+([a-zA-Z0-9_-]+)\s*\{`)
			levelRe := regexp.MustCompile(`(?i)level\s+([a-zA-Z0-9_-]+)`)
			for scanner.Scan() {
				line := scanner.Text()
				if curMod != "" {
					if m := levelRe.FindStringSubmatch(line); len(m) > 1 {
						if !isInternalModule(curMod) {
							if info.ProvisionedModules == nil {
								info.ProvisionedModules = make(map[string]string)
							}
							info.ProvisionedModules[curMod] = strings.ToLower(m[1])
						}
					}
					if strings.Contains(line, "}") {
						curMod = ""
					}
				} else if m := provisionRe.FindStringSubmatch(line); len(m) > 1 {
					curMod = strings.ToLower(m[1])
				}
			}

		case name == "mcp_module.xml":
			scanner := newLimitedScanner(tr)
			inSysInfo := false
			isHostnameVar := false
			curMod := ""
			inUse := false
			for scanner.Scan() {
				line := scanner.Text()
				if strings.Contains(line, "<system_information>") {
					inSysInfo = true
					continue
				}
				if strings.Contains(line, "</system_information>") {
					inSysInfo = false
					continue
				}
				if inSysInfo {
					if m := chassisRe.FindStringSubmatch(line); len(m) > 1 && m[1] != "" {
						info.ChassisSerialNumber = strings.TrimSpace(m[1])
					}
					if m := platformRe.FindStringSubmatch(line); len(m) > 1 && m[1] != "" && info.Platform == "" {
						info.Platform = strings.TrimSpace(m[1])
					}
					if m := productRe.FindStringSubmatch(line); len(m) > 1 && strings.TrimSpace(m[1]) != "" && info.Product == "" {
						info.Product = strings.TrimSpace(m[1])
					}
				}
				if m := mcpRegKeyRe.FindStringSubmatch(line); len(m) > 1 && !isPlaceholderValue(m[1]) && info.RegistrationKey == "" {
					info.RegistrationKey = strings.TrimSpace(m[1])
				}

				// MCP Hostname DB variable
				if strings.Contains(line, "<name>hostname</name>") {
					isHostnameVar = true
					continue
				}
				if isHostnameVar {
					if strings.Contains(line, "</db_variable>") {
						isHostnameVar = false
					} else if m := regexp.MustCompile(`<value>([^<]+)</value>`).FindStringSubmatch(line); len(m) > 1 {
						val := strings.TrimSpace(m[1])
						if val != "" && (info.Hostname == "" || !strings.Contains(info.Hostname, ".")) {
							info.Hostname = val
						}
						isHostnameVar = false
					}
				}

				// MCP Provision module items
				if m := regexp.MustCompile(`<provision_name>([^<]+)</provision_name>`).FindStringSubmatch(line); len(m) > 1 {
					curMod = strings.ToLower(strings.TrimSpace(m[1]))
					inUse = false
				}
				if curMod != "" {
					if strings.Contains(line, "<in_use>1</in_use>") {
						inUse = true
					}
					if m := regexp.MustCompile(`<provision_level>([0-9]+)</provision_level>`).FindStringSubmatch(line); len(m) > 1 {
						levelNum := m[1]
						levelStr := "none"
						switch levelNum {
						case "2":
							levelStr = "minimum"
						case "3":
							levelStr = "nominal"
						case "4":
							levelStr = "dedicated"
						}
						if !isInternalModule(curMod) && (inUse || levelNum != "1") {
							if info.ProvisionedModules == nil {
								info.ProvisionedModules = make(map[string]string)
							}
							if _, exists := info.ProvisionedModules[curMod]; !exists {
								info.ProvisionedModules[curMod] = levelStr
							}
						}
						curMod = ""
						inUse = false
					}
				}
			}
		}
	}

	info.PopulateCaseAttributes()
	info.EvaluateLifecycle(time.Now())
	return info, nil
}

// GetSystemInfo queries the live BIG-IP or BIG-IQ appliance via iControl REST endpoints
// (/mgmt/tm/sys/* with BIG-IQ fallbacks to /mgmt/shared/identified-devices/config/device-info
// and /mgmt/shared/resolver/device-groups/cm-shared-all-big-iqs/devices).
func (c *Client) GetSystemInfo(ctx context.Context) (*SystemInfo, error) {
	info := &SystemInfo{
		Source: fmt.Sprintf("appliance: %s (iControl REST)", c.Host),
	}

	errAuthFailed := errors.New("appliance authentication failed")

	doGet := func(apiPath string, maxBytes int64) ([]byte, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		u := fmt.Sprintf("%s%s", c.BaseURL(), apiPath)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.doWithAuth(req)
		if err != nil {
			c.authMu.Lock()
			hasLoginErr := c.loginFailedErr != nil
			c.authMu.Unlock()
			if hasLoginErr {
				return nil, fmt.Errorf("%w: %w", errAuthFailed, err)
			}
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("%w on %s (HTTP 401): verify appliance username and password", errAuthFailed, c.Host)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("status %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	}

	checkFatal := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errAuthFailed) {
			return err
		}
		return nil
	}

	// 1. Hardware & Serial
	if body, err := doGet("/mgmt/tm/sys/hardware", 1024*1024); err == nil {
		parseHardwareJSON(body, info)
	} else if fErr := checkFatal(err); fErr != nil {
		return nil, fErr
	}

	// 2. Version & Build
	if body, err := doGet("/mgmt/tm/sys/version", 512*1024); err == nil {
		parseVersionJSON(body, info)
	} else if fErr := checkFatal(err); fErr != nil {
		return nil, fErr
	}

	// 3. License
	if body, err := doGet("/mgmt/tm/sys/license", 512*1024); err == nil {
		parseLicenseJSON(body, info)
	} else if fErr := checkFatal(err); fErr != nil {
		return nil, fErr
	}

	// 4. Hostname
	if body, err := doGet("/mgmt/tm/sys/global-settings", 256*1024); err == nil {
		var gs struct {
			Hostname string `json:"hostname"`
		}
		if json.Unmarshal(body, &gs) == nil && gs.Hostname != "" {
			info.Hostname = gs.Hostname
		}
	} else if fErr := checkFatal(err); fErr != nil {
		return nil, fErr
	}

	// 5. Provisioned Modules
	if body, err := doGet("/mgmt/tm/sys/provision", 256*1024); err == nil {
		parseProvisionJSON(body, info)
	} else if fErr := checkFatal(err); fErr != nil {
		return nil, fErr
	}

	// 6. BIG-IQ / restjavad shared device-info & self-resolver fallbacks when /mgmt/tm/sys/* is unavailable
	if info.ChassisSerialNumber == "" || info.Version == "" || info.Hostname == "" {
		if body, err := doGet("/mgmt/shared/identified-devices/config/device-info", 512*1024); err == nil {
			parseDeviceInfoJSON(body, info)
		} else if fErr := checkFatal(err); fErr != nil {
			return nil, fErr
		}
	}

	if info.Version == "" || info.Hostname == "" || info.Product == "" {
		if body, err := doGet("/mgmt/shared/resolver/device-groups/cm-shared-all-big-iqs/devices", 512*1024); err == nil {
			parseBigIQResolverDevicesJSON(body, c.Host, info)
		} else if fErr := checkFatal(err); fErr != nil {
			return nil, fErr
		}
	}

	if info.ChassisSerialNumber == "" && info.RegistrationKey == "" && info.Version == "" {
		return nil, fmt.Errorf("failed to retrieve system information from %s via iControl REST", c.Host)
	}

	info.PopulateCaseAttributes()
	info.EvaluateLifecycle(time.Now())
	return info, nil
}

// GetSystemInfoSSH retrieves hardware and system information via SSH executing tmsh commands.
func GetSystemInfoSSH(ctx context.Context, opts SCPOptions) (*SystemInfo, error) {
	clientConfig, err := BuildSSHClientConfig(opts)
	if err != nil {
		return nil, fmt.Errorf("failed to configure SSH client: %w", err)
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
		return nil, fmt.Errorf("SSH connection to %s failed: %w", addr, err)
	}
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientConfig)
	if err != nil {
		return nil, fmt.Errorf("SSH handshake failed: %w", err)
	}
	defer sshConn.Close()

	sshClient := ssh.NewClient(sshConn, chans, reqs)
	defer sshClient.Close()

	runSSHCmd := func(commandStr string) (string, string, error) {
		session, err := sshClient.NewSession()
		if err != nil {
			return "", "", fmt.Errorf("failed to create SSH session: %w", err)
		}
		defer session.Close()

		var stdout, stderr bytes.Buffer
		session.Stdout = &stdout
		session.Stderr = &stderr

		runDone := make(chan error, 1)
		go func() {
			runDone <- session.Run(commandStr)
		}()

		select {
		case <-ctx.Done():
			_ = session.Signal(ssh.SIGINT)
			_ = session.Close()
			return "", "", ctx.Err()
		case err := <-runDone:
			return stdout.String(), stderr.String(), err
		}
	}

	cmd := `tmsh -q -c "show sys hardware; show sys version; show sys license; list sys global-settings hostname; list sys provision"`
	outStr, errStr, err := runSSHCmd(cmd)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// If the user's login shell is tmsh (e.g. admin user), running "tmsh -q -c ..." returns
		// 'Syntax Error: unexpected argument "tmsh"'. Fall back to direct tmsh command execution.
		if strings.Contains(errStr, "unexpected argument \"tmsh\"") || strings.Contains(err.Error(), "unexpected argument \"tmsh\"") {
			directCmd := `show sys hardware; show sys version; show sys license; list sys global-settings hostname; list sys provision`
			outStr, errStr, err = runSSHCmd(directCmd)
		}
		if err != nil {
			return nil, fmt.Errorf("tmsh commands failed over SSH: %w (stderr: %s)", err, strings.TrimSpace(errStr))
		}
	}

	info := parseTmshOutput(outStr)
	info.Source = fmt.Sprintf("appliance: %s (SSH)", host)
	info.PopulateCaseAttributes()
	info.EvaluateLifecycle(time.Now())
	return info, nil
}

func parseHardwareJSON(body []byte, info *SystemInfo) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return
	}

	findNestedString(raw, func(key, val string) {
		k := strings.ToLower(key)
		switch {
		case (k == "bigipchassisserialnum" || k == "chassisserialnumber" || k == "systemserialnumber") && info.ChassisSerialNumber == "":
			info.ChassisSerialNumber = val
		case k == "platform" && info.Platform == "":
			info.Platform = val
		case (k == "product" || k == "appliancetype") && info.Product == "":
			info.Product = val
		case (k == "basemac" || k == "macaddress") && info.BaseMac == "":
			info.BaseMac = val
		}
	})
}

func parseVersionJSON(body []byte, info *SystemInfo) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return
	}

	findNestedString(raw, func(key, val string) {
		k := strings.ToLower(key)
		switch k {
		case "version":
			if info.Version == "" {
				info.Version = val
			}
		case "build":
			if info.Build == "" {
				info.Build = val
			}
		case "edition":
			if info.Edition == "" {
				info.Edition = val
			}
		case "product":
			if info.Product == "" {
				info.Product = val
			}
		}
	})
}

func parseLicenseJSON(body []byte, info *SystemInfo) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return
	}

	findNestedString(raw, func(key, val string) {
		k := strings.ToLower(key)
		if (k == "registrationkey" || k == "baseregkey") && info.RegistrationKey == "" && !isPlaceholderValue(val) {
			info.RegistrationKey = strings.TrimSpace(val)
		}
	})
}

func parseProvisionJSON(body []byte, info *SystemInfo) {
	var resp struct {
		Items []struct {
			Name  string `json:"name"`
			Level string `json:"level"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &resp); err == nil && len(resp.Items) > 0 {
		for _, item := range resp.Items {
			lvl := strings.ToLower(strings.TrimSpace(item.Level))
			name := strings.ToLower(strings.TrimSpace(item.Name))
			if name != "" && lvl != "" && lvl != "none" && !isInternalModule(name) {
				if info.ProvisionedModules == nil {
					info.ProvisionedModules = make(map[string]string)
				}
				info.ProvisionedModules[name] = lvl
			}
		}
	}
}

// parseDeviceInfoJSON extracts system metadata from /mgmt/shared/identified-devices/config/device-info
// (used by BIG-IQ and BIG-IP restjavad DeviceInfoWorker; fields documented in F5 CloudDocs bigiq_device_info).
func parseDeviceInfoJSON(body []byte, info *SystemInfo) {
	var d struct {
		ChassisSerialNumber   string `json:"chassisSerialNumber"`
		BigipChassisSerialNum string `json:"bigipChassisSerialNum"`
		SystemSerialNumber    string `json:"systemSerialNumber"`
		HostBoardSerial       string `json:"hostBoardSerial"`
		RegistrationKey       string `json:"registrationKey"`
		BaseRegKey            string `json:"baseRegKey"`
		Platform              string `json:"platform"`
		MarketingName         string `json:"marketingName"`
		Product               string `json:"product"`
		ProductCode           string `json:"productCode"`
		Version               string `json:"version"`
		ProductVersion        string `json:"productVersion"`
		Build                 string `json:"build"`
		ProductBuild          string `json:"productBuild"`
		Edition               string `json:"edition"`
		PackageEdition        string `json:"packageEdition"`
		Hostname              string `json:"hostname"`
		MCPDeviceName         string `json:"mcpDeviceName"`
		BaseMac               string `json:"baseMac"`
		BaseMacAddress        string `json:"baseMacAddress"`
		Slots                 []struct {
			Product  string `json:"product"`
			Version  string `json:"version"`
			Build    string `json:"build"`
			IsActive bool   `json:"isActive"`
		} `json:"slots"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return
	}

	if info.ChassisSerialNumber == "" {
		for _, s := range []string{d.ChassisSerialNumber, d.BigipChassisSerialNum, d.SystemSerialNumber, d.HostBoardSerial} {
			if strings.TrimSpace(s) != "" {
				info.ChassisSerialNumber = strings.TrimSpace(s)
				break
			}
		}
	}
	if info.RegistrationKey == "" {
		for _, s := range []string{d.RegistrationKey, d.BaseRegKey} {
			if !isPlaceholderValue(s) {
				info.RegistrationKey = strings.TrimSpace(s)
				break
			}
		}
	}
	if info.Platform == "" {
		if strings.TrimSpace(d.Platform) != "" {
			info.Platform = strings.TrimSpace(d.Platform)
		} else if strings.TrimSpace(d.MarketingName) != "" {
			info.Platform = strings.TrimSpace(d.MarketingName)
		}
	}
	if info.Product == "" {
		if strings.TrimSpace(d.Product) != "" {
			info.Product = strings.TrimSpace(d.Product)
		} else if strings.TrimSpace(d.ProductCode) != "" {
			info.Product = strings.TrimSpace(d.ProductCode)
		}
	}
	if info.Version == "" {
		if strings.TrimSpace(d.Version) != "" {
			info.Version = strings.TrimSpace(d.Version)
		} else if strings.TrimSpace(d.ProductVersion) != "" {
			info.Version = strings.TrimSpace(d.ProductVersion)
		}
	}
	if info.Build == "" {
		if strings.TrimSpace(d.Build) != "" {
			info.Build = strings.TrimSpace(d.Build)
		} else if strings.TrimSpace(d.ProductBuild) != "" {
			info.Build = strings.TrimSpace(d.ProductBuild)
		}
	}
	if info.Edition == "" {
		if strings.TrimSpace(d.Edition) != "" {
			info.Edition = strings.TrimSpace(d.Edition)
		} else if strings.TrimSpace(d.PackageEdition) != "" {
			info.Edition = strings.TrimSpace(d.PackageEdition)
		}
	}
	if info.Hostname == "" {
		if strings.TrimSpace(d.Hostname) != "" {
			info.Hostname = strings.TrimSpace(d.Hostname)
		} else if mcp := strings.TrimPrefix(strings.TrimSpace(d.MCPDeviceName), "/Common/"); mcp != "" {
			info.Hostname = mcp
		}
	}
	if info.BaseMac == "" {
		if strings.TrimSpace(d.BaseMac) != "" {
			info.BaseMac = strings.TrimSpace(d.BaseMac)
		} else if strings.TrimSpace(d.BaseMacAddress) != "" {
			info.BaseMac = strings.TrimSpace(d.BaseMacAddress)
		}
	}
	for _, slot := range d.Slots {
		if !slot.IsActive {
			continue
		}
		if info.Product == "" && strings.TrimSpace(slot.Product) != "" {
			info.Product = strings.TrimSpace(slot.Product)
		}
		if info.Version == "" && strings.TrimSpace(slot.Version) != "" {
			info.Version = strings.TrimSpace(slot.Version)
		}
		if info.Build == "" && strings.TrimSpace(slot.Build) != "" {
			info.Build = strings.TrimSpace(slot.Build)
		}
	}
}

// parseBigIQResolverDevicesJSON extracts BIG-IQ self-node version/hostname/product metadata from
// /mgmt/shared/resolver/device-groups/cm-shared-all-big-iqs/devices.
func parseBigIQResolverDevicesJSON(body []byte, targetHost string, info *SystemInfo) {
	type resolverItem struct {
		Address           string `json:"address"`
		ManagementAddress string `json:"managementAddress"`
		Hostname          string `json:"hostname"`
		Product           string `json:"product"`
		Version           string `json:"version"`
		Build             string `json:"build"`
		Edition           string `json:"edition"`
	}
	var resp struct {
		Items []resolverItem `json:"items"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || len(resp.Items) == 0 {
		return
	}

	selected := &resp.Items[0]
	for i := range resp.Items {
		it := &resp.Items[i]
		if strings.EqualFold(it.Address, targetHost) ||
			strings.EqualFold(it.ManagementAddress, targetHost) ||
			strings.EqualFold(it.Hostname, targetHost) ||
			it.Address == "127.0.0.1" {
			selected = it
			break
		}
	}

	if info.Product == "" && strings.TrimSpace(selected.Product) != "" {
		info.Product = strings.TrimSpace(selected.Product)
	}
	if info.Version == "" && strings.TrimSpace(selected.Version) != "" {
		info.Version = strings.TrimSpace(selected.Version)
	}
	if info.Build == "" && strings.TrimSpace(selected.Build) != "" {
		info.Build = strings.TrimSpace(selected.Build)
	}
	if info.Edition == "" && strings.TrimSpace(selected.Edition) != "" {
		info.Edition = strings.TrimSpace(selected.Edition)
	}
	if info.Hostname == "" && strings.TrimSpace(selected.Hostname) != "" {
		info.Hostname = strings.TrimSpace(selected.Hostname)
	}
}

func findNestedString(node any, cb func(key, val string)) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			if str, ok := child.(string); ok && str != "" {
				cb(k, str)
			} else if childMap, ok := child.(map[string]any); ok {
				// Handle TMOS description / value nested stat structure: {"description": "..."}
				if desc, ok := childMap["description"].(string); ok && desc != "" {
					cb(k, desc)
				}
				if val, ok := childMap["value"].(string); ok && val != "" {
					cb(k, val)
				}
				findNestedString(childMap, cb)
			} else {
				findNestedString(child, cb)
			}
		}
	case []any:
		for _, item := range v {
			findNestedString(item, cb)
		}
	}
}

func parseTmshOutput(output string) *SystemInfo {
	info := &SystemInfo{}
	scanner := bufio.NewScanner(strings.NewReader(output))

	chassisRe := regexp.MustCompile(`(?i)(?:Chassis Serial|Serial Number)\s+([^\s]+)`)
	regKeyRe := regexp.MustCompile(`(?i)Registration Key\s+([A-Z0-9-]+)`)
	platformRe := regexp.MustCompile(`(?i)(?:Platform\s+Name|Platform)\s+([^\r\n]+)`)
	hardwareTypeRe := regexp.MustCompile(`(?i)^\s*Type\s+([A-Z0-9]+)`)
	macRe := regexp.MustCompile(`(?i)Base MAC\s+([0-9a-fA-F:]+)`)
	versionRe := regexp.MustCompile(`(?i)Version\s+([0-9.]+)`)
	buildRe := regexp.MustCompile(`(?i)Build\s+([0-9.]+)`)
	editionRe := regexp.MustCompile(`(?i)Edition\s+(.+)`)
	productRe := regexp.MustCompile(`(?i)Product\s+(.+)`)
	hostnameRe := regexp.MustCompile(`(?i)hostname\s+([^\s;]+)`)
	provisionRe := regexp.MustCompile(`(?i)(?:sys\s+)?provision\s+([a-zA-Z0-9_-]+)\s*\{`)
	levelRe := regexp.MustCompile(`(?i)level\s+([a-zA-Z0-9_-]+)`)

	curMod := ""
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if curMod != "" {
			if m := levelRe.FindStringSubmatch(line); len(m) > 1 {
				lvl := strings.ToLower(m[1])
				if !isInternalModule(curMod) && lvl != "none" {
					if info.ProvisionedModules == nil {
						info.ProvisionedModules = make(map[string]string)
					}
					info.ProvisionedModules[curMod] = lvl
				}
			}
			if strings.Contains(line, "}") {
				curMod = ""
			}
			continue
		} else if m := provisionRe.FindStringSubmatch(line); len(m) > 1 {
			curMod = strings.ToLower(m[1])
			continue
		}

		if m := chassisRe.FindStringSubmatch(line); len(m) > 1 && info.ChassisSerialNumber == "" {
			info.ChassisSerialNumber = m[1]
		}
		if m := regKeyRe.FindStringSubmatch(line); len(m) > 1 && info.RegistrationKey == "" && !isPlaceholderValue(m[1]) {
			info.RegistrationKey = strings.TrimSpace(m[1])
		}
		if m := macRe.FindStringSubmatch(line); len(m) > 1 && info.BaseMac == "" {
			info.BaseMac = m[1]
		}
		if m := platformRe.FindStringSubmatch(line); len(m) > 1 && info.Platform == "" {
			val := strings.TrimSpace(m[1])
			if !strings.EqualFold(val, "information") && !strings.EqualFold(val, "status") {
				info.Platform = val
			}
		}
		if m := hardwareTypeRe.FindStringSubmatch(line); len(m) > 1 {
			typeCode := strings.ToUpper(strings.TrimSpace(m[1]))
			if _, ok := LookupPlatformByID(typeCode); ok {
				info.Platform = typeCode
			}
		}
		if m := versionRe.FindStringSubmatch(line); len(m) > 1 && info.Version == "" {
			info.Version = m[1]
		}
		if m := buildRe.FindStringSubmatch(line); len(m) > 1 && info.Build == "" {
			info.Build = m[1]
		}
		if m := editionRe.FindStringSubmatch(line); len(m) > 1 && info.Edition == "" {
			info.Edition = m[1]
		}
		if m := productRe.FindStringSubmatch(line); len(m) > 1 && info.Product == "" {
			info.Product = m[1]
		}
		if m := hostnameRe.FindStringSubmatch(line); len(m) > 1 && info.Hostname == "" {
			info.Hostname = m[1]
		}
	}

	return info
}
