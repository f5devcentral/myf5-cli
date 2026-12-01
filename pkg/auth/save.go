package auth

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// SaveOptions specifies credentials to write or update in the private credentials file.
type SaveOptions struct {
	Path                string // Optional override; defaults to DefaultCredentialsPath()
	Profile             string // Optional profile name; defaults to "default"
	ClientID            string
	ClientSecret        []byte
	IHealthClientID     string
	IHealthClientSecret []byte
}

// Zero overwrites all secret buffers in SaveOptions.
func (o *SaveOptions) Zero() {
	if o == nil {
		return
	}
	if len(o.ClientSecret) > 0 {
		ZeroBytes(o.ClientSecret)
		o.ClientSecret = nil
	}
	if len(o.IHealthClientSecret) > 0 {
		ZeroBytes(o.IHealthClientSecret)
		o.IHealthClientSecret = nil
	}
}

// DefaultCredentialsPath returns the primary private credentials file path for the current user.
// Precedence: $F5_CREDENTIALS_FILE -> ~/.f5api_credentials (%USERPROFILE%\.f5api_credentials on Windows)
// -> %APPDATA%\f5\credentials (Windows fallback if UserHomeDir is unavailable).
func DefaultCredentialsPath() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("F5_CREDENTIALS_FILE")); custom != "" {
		return custom, nil
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".f5api_credentials"), nil
	}
	if runtime.GOOS == "windows" {
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			return filepath.Join(appData, "f5", "credentials"), nil
		}
	}
	return "", errors.New("could not determine user home directory for .f5api_credentials")
}

func validateCredentialField(name, val string) error {
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("%s contains invalid newline or control characters", name)
	}
	return nil
}

func validateProfileName(profile string) error {
	if strings.ContainsAny(profile, "\r\n\x00[]") {
		return fmt.Errorf("invalid profile name %q: must not contain brackets or control characters", profile)
	}
	return nil
}

// SaveCredentials validates and atomically saves or updates API credentials in the private
// credentials file, preserving unrelated profiles, keys, and comments.
// On Unix/macOS the file is written with mode 0600; on Windows it is locked down with a
// protected owner-only NTFS DACL (equivalent to chmod 600).
// Returns the resolved file path and a human-readable security summary.
func SaveCredentials(opts SaveOptions) (string, string, error) {
	profile := strings.TrimSpace(opts.Profile)
	if profile == "" {
		profile = "default"
	}
	if err := validateProfileName(profile); err != nil {
		return "", "", err
	}

	cid := strings.TrimSpace(opts.ClientID)
	csec := strings.TrimSpace(string(opts.ClientSecret))
	ihID := strings.TrimSpace(opts.IHealthClientID)
	ihSec := strings.TrimSpace(string(opts.IHealthClientSecret))

	hasMyF5 := cid != "" || csec != ""
	hasIHealth := ihID != "" || ihSec != ""
	if !hasMyF5 && !hasIHealth {
		return "", "", errors.New("at least one complete client_id / client_secret pair must be provided")
	}
	if hasMyF5 && (cid == "" || csec == "") {
		return "", "", errors.New("both MyF5 client_id and client_secret are required together")
	}
	if hasIHealth && (ihID == "" || ihSec == "") {
		return "", "", errors.New("both iHealth client_id and client_secret are required together")
	}

	for _, kv := range []struct{ k, v string }{
		{"client_id", cid},
		{"client_secret", csec},
		{"ihealth_client_id", ihID},
		{"ihealth_client_secret", ihSec},
	} {
		if err := validateCredentialField(kv.k, kv.v); err != nil {
			return "", "", err
		}
	}

	targetPath := strings.TrimSpace(opts.Path)
	if targetPath == "" {
		var err error
		targetPath, err = DefaultCredentialsPath()
		if err != nil {
			return "", "", err
		}
	}

	// Refuse to follow symlinks or overwrite directories.
	var existing []byte
	if linfo, err := os.Lstat(targetPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("refusing to write credentials through symlink %s", targetPath)
		}
		if !linfo.Mode().IsRegular() {
			return "", "", fmt.Errorf("credentials path %s is not a regular file", targetPath)
		}
		existing, err = os.ReadFile(targetPath)
		if err != nil {
			return "", "", fmt.Errorf("failed reading existing credentials file %s: %w", targetPath, err)
		}
		defer ZeroBytes(existing)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("failed inspecting credentials path %s: %w", targetPath, err)
	}

	updates := make([]struct{ key, val string }, 0, 4)
	if hasMyF5 {
		updates = append(updates,
			struct{ key, val string }{"client_id", cid},
			struct{ key, val string }{"client_secret", csec},
		)
	}
	if hasIHealth {
		updates = append(updates,
			struct{ key, val string }{"ihealth_client_id", ihID},
			struct{ key, val string }{"ihealth_client_secret", ihSec},
		)
	}

	merged := mergeCredentialsINI(existing, profile, updates)
	defer ZeroBytes(merged)

	secSummary, err := writePrivateFileAtomic(targetPath, merged)
	if err != nil {
		return "", "", err
	}
	return targetPath, secSummary, nil
}

// mergeCredentialsINI merges key/value updates into an INI/KEY=VALUE credentials file while
// preserving unrelated profiles, keys (such as api_key or proxy), and user comments.
func mergeCredentialsINI(existing []byte, profile string, updates []struct{ key, val string }) []byte {
	targetSection := strings.ToLower(strings.TrimSpace(profile))
	if targetSection == "" {
		targetSection = "default"
	}

	// Map canonical key names to aliases that should be replaced in-place to avoid duplicates.
	aliasGroup := map[string]string{
		"client_id":             "client_id",
		"clientid":              "client_id",
		"f5_client_id":          "client_id",
		"id":                    "client_id",
		"client_secret":         "client_secret",
		"clientsecret":          "client_secret",
		"f5_client_secret":      "client_secret",
		"secret":                "client_secret",
		"ihealth_client_id":     "ihealth_client_id",
		"ihealth_clientid":      "ihealth_client_id",
		"ihealth_client_secret": "ihealth_client_secret",
		"ihealth_clientsecret":  "ihealth_client_secret",
	}

	updateMap := make(map[string]string, len(updates))
	for _, u := range updates {
		updateMap[u.key] = u.val
	}

	raw := strings.ReplaceAll(string(existing), "\r\n", "\n")
	raw = strings.TrimRight(raw, "\n")

	var lines []string
	if strings.TrimSpace(raw) != "" {
		lines = strings.Split(raw, "\n")
	}

	// Detect whether existing file uses INI [section] headers.
	hasSections := false
	hasTargetSection := false
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			hasSections = true
			sec := strings.ToLower(strings.TrimSpace(t[1 : len(t)-1]))
			if sec == targetSection {
				hasTargetSection = true
			}
		}
	}

	// If existing file is flat KEY=VALUE (no sections) and we are updating "default",
	// keep it flat KEY=VALUE cleanly; otherwise write inside [profile].
	useFlatTopLevel := !hasSections && targetSection == "default"

	var out bytes.Buffer
	written := make(map[string]bool)

	flushMissing := func() {
		for _, u := range updates {
			if !written[u.key] {
				out.WriteString(u.key)
				out.WriteString(" = ")
				out.WriteString(u.val)
				out.WriteByte('\n')
				written[u.key] = true
			}
		}
	}

	if len(lines) == 0 {
		out.WriteString("# MyF5 CLI credentials (managed by `myf5 doctor`)\n")
		out.WriteString("[" + profile + "]\n")
		flushMissing()
		return out.Bytes()
	}

	currentSection := ""
	inTarget := useFlatTopLevel

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if inTarget {
				flushMissing()
			}
			currentSection = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			inTarget = currentSection == targetSection
			out.WriteString(line)
			out.WriteByte('\n')
			continue
		}

		if inTarget && trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
			if parts := strings.SplitN(trimmed, "=", 2); len(parts) == 2 {
				rawKey := strings.ToLower(strings.TrimSpace(parts[0]))
				if canon, ok := aliasGroup[rawKey]; ok {
					if newVal, updating := updateMap[canon]; updating {
						if !written[canon] {
							out.WriteString(canon)
							out.WriteString(" = ")
							out.WriteString(newVal)
							out.WriteByte('\n')
							written[canon] = true
						}
						continue
					}
				}
			}
		}

		out.WriteString(line)
		out.WriteByte('\n')
	}

	if inTarget {
		flushMissing()
	} else if !hasTargetSection {
		if out.Len() > 0 && !bytes.HasSuffix(out.Bytes(), []byte("\n\n")) {
			out.WriteByte('\n')
		}
		out.WriteString("[" + profile + "]\n")
		flushMissing()
	}

	return out.Bytes()
}

func writePrivateFileAtomic(targetPath string, data []byte) (string, error) {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("failed creating credentials directory %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".f5api_credentials.tmp-*")
	if err != nil {
		return "", fmt.Errorf("failed creating temporary credentials file: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	// Lock down permissions BEFORE writing secret bytes.
	if err := preWriteLockDown(tmp, tmpPath); err != nil {
		_ = tmp.Close()
		return "", err
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("failed writing credentials: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("failed syncing credentials file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("failed closing temporary credentials file: %w", err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return "", fmt.Errorf("failed saving credentials file %s: %w", targetPath, err)
	}
	success = true

	summary, err := postSaveLockDown(targetPath)
	if err != nil {
		return "", err
	}
	return summary, nil
}
