//go:build windows

package auth

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

func lockDownWindowsACL(path string) error {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("failed resolving current Windows user SID: %w", err)
	}
	if user == nil || user.User.Sid == nil {
		return fmt.Errorf("current Windows user SID is empty")
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(user.User.Sid)

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_READ | windows.GENERIC_WRITE,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
			},
		},
	}

	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("failed building owner-only Windows NTFS DACL: %w", err)
	}

	// PROTECTED_DACL_SECURITY_INFORMATION blocks inherited ACEs so only the current user SID has access.
	err = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	if err != nil {
		return fmt.Errorf("failed applying owner-only NTFS ACL to %s: %w", path, err)
	}
	return nil
}

func preWriteLockDown(_ *os.File, tmpPath string) error {
	return lockDownWindowsACL(tmpPath)
}

func postSaveLockDown(path string) (string, error) {
	if err := lockDownWindowsACL(path); err != nil {
		return "", err
	}
	return "Windows NTFS protected DACL (current user read/write only)", nil
}

// InspectCredentialFileSecurity checks whether the file has a protected NTFS DACL on Windows.
// Returns (statusDescription, warningMessage, err).
func InspectCredentialFileSecurity(path string) (string, string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", "", err
	}
	if sd == nil {
		return "unknown NTFS ACL", fmt.Sprintf("could not verify NTFS ACL on %s; recommended: icacls %q /inheritance:r /grant:r \"%%USERNAME%%:(R,W)\"", path, path), nil
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return "NTFS ACL present", "", nil
	}
	if ctrl&windows.SE_DACL_PROTECTED != 0 {
		return "Windows NTFS protected DACL (inheritance disabled)", "", nil
	}
	return "Windows NTFS inherited ACL", fmt.Sprintf("file inherits parent NTFS permissions; run 'myf5 doctor --configure' or: icacls %q /inheritance:r /grant:r \"%%USERNAME%%:(R,W)\"", path), nil
}
