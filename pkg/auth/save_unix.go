//go:build !windows

package auth

import (
	"fmt"
	"os"
)

func preWriteLockDown(f *os.File, _ string) error {
	if err := f.Chmod(0600); err != nil {
		return fmt.Errorf("failed setting mode 0600 on temporary credentials file: %w", err)
	}
	return nil
}

func postSaveLockDown(path string) (string, error) {
	if err := os.Chmod(path, 0600); err != nil {
		return "", fmt.Errorf("failed setting mode 0600 on %s: %w", path, err)
	}
	return "POSIX mode 0600 (owner read/write only)", nil
}

// InspectCredentialFileSecurity checks the permissions of a credentials file on Unix/macOS.
// Returns (statusDescription, warningMessage, err).
func InspectCredentialFileSecurity(path string) (string, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", "", err
	}
	perm := info.Mode().Perm()
	if perm&0002 != 0 {
		return fmt.Sprintf("mode %04o", perm), "", fmt.Errorf("world-writable credential file (mode %04o); run: chmod 600 %s", perm, path)
	}
	if perm&0077 != 0 {
		return fmt.Sprintf("mode %04o", perm), fmt.Sprintf("file permissions %04o allow group/other access; recommended: chmod 600 %s", perm, path), nil
	}
	return fmt.Sprintf("mode %04o (owner-only)", perm), "", nil
}
