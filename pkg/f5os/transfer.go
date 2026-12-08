package f5os

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"myf5-cli/pkg/auth"
	"myf5-cli/pkg/client"
)

// TransferMethod selects the transport protocol for F5OS file operations.
type TransferMethod string

const (
	// MethodAuto attempts RESTCONF first (when REST credentials are present) and fails over to legacy SCP.
	MethodAuto TransferMethod = "auto"
	// MethodREST forces RESTCONF HTTP transfer.
	MethodREST TransferMethod = "rest"
	// MethodSCP forces legacy SCP over SSH transfer.
	MethodSCP TransferMethod = "scp"
)

// ErrRemotePathNotFound indicates that F5OS file/list reported the target virtual directory does not exist.
var ErrRemotePathNotFound = errors.New("F5OS remote path not found")

// FileEntry represents an entry returned by POST .../f5-utils-file-transfer:file/list.
type FileEntry struct {
	Name string `json:"name"`
	Date string `json:"date,omitempty"`
	Size string `json:"size,omitempty"`
}

// TenantImage represents an entry returned by GET .../f5-tenant-images:images.
type TenantImage struct {
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`
	Status string `json:"status,omitempty"`
	Date   string `json:"date,omitempty"`
	Size   string `json:"size,omitempty"`
}

// FailoverLogger receives diagnostic messages when the transfer falls back
// between REST and SCP. It never relates to HA device failover.
type FailoverLogger func(format string, args ...any)

// TransferOptions configures RESTCONF and SSH/SCP transfer fallback options for F5OS appliances.
type TransferOptions struct {
	Method                TransferMethod
	Role                  string
	DestDir               string
	Port                  int // RESTCONF port (0 = auto 8888 -> 443)
	SSHPort               int // SSH port (0 = 22)
	Username              string
	Password              string
	PasswordBytes         []byte
	SkipTLSVerify         bool
	CACertPath            string
	TLSPinSHA256          string
	ClientCertPath        string
	ClientKeyPath         string
	IdentityFile          string
	SSHPassphrase         string
	SSHPassphraseBytes    []byte
	KnownHostsPath        string
	InsecureIgnoreHostKey bool
	HostKeyCallback       ssh.HostKeyCallback
	Timeout               time.Duration
	HTTPClient            *http.Client
}

// Zero securely scrubs password and SSH passphrase bytes from memory.
func (o *TransferOptions) Zero() {
	if o == nil {
		return
	}
	if len(o.PasswordBytes) > 0 {
		auth.ZeroBytes(o.PasswordBytes)
		o.PasswordBytes = nil
	}
	if len(o.SSHPassphraseBytes) > 0 {
		auth.ZeroBytes(o.SSHPassphraseBytes)
		o.SSHPassphraseBytes = nil
	}
	o.Password = ""
	o.SSHPassphrase = ""
}

func validateVirtualPath(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("remote F5OS path cannot be empty")
	}
	for _, r := range p {
		if r < 32 || r == 127 {
			return fmt.Errorf("invalid F5OS path %q: control characters are prohibited", p)
		}
	}
	if strings.ContainsAny(p, ";|&`$<>\"'\\") {
		return fmt.Errorf("invalid F5OS path %q: prohibited shell metacharacters", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("invalid F5OS path %q: path traversal ('..') is prohibited", p)
		}
	}
	return nil
}

// DefaultUploadDir chooses the appropriate F5OS virtual upload directory (with trailing slash)
// based on platform role and filename extension.
func DefaultUploadDir(role, filename string) string {
	if role == RoleVELOSPartition {
		return "images/"
	}
	lower := strings.ToLower(strings.TrimSpace(filename))
	switch {
	case strings.HasSuffix(lower, ".iso") || strings.HasSuffix(lower, ".iso.tar"):
		return "images/staging/"
	case strings.HasSuffix(lower, ".bundle") ||
		strings.HasSuffix(lower, ".qcow2") ||
		strings.HasSuffix(lower, ".qcow2.zip") ||
		strings.HasSuffix(lower, ".tar") ||
		strings.HasSuffix(lower, ".yaml") ||
		strings.HasSuffix(lower, ".yml"):
		if role == RoleRSeries {
			return "images/tenant/"
		}
		return "images/"
	default:
		return "images/"
	}
}

// NormalizeUploadDir validates an explicit upload directory and guarantees a single trailing slash.
func NormalizeUploadDir(dir string) (string, error) {
	if err := validateVirtualPath(dir); err != nil {
		return "", err
	}
	clean := path.Clean(strings.TrimSpace(dir))
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." {
		return "", fmt.Errorf("invalid upload directory %q", dir)
	}
	return clean + "/", nil
}

// SplitDownloadPath splits a user-supplied F5OS remote path into the (file-path, file-name) pair
// expected by RESTCONF start-download (with trailing slash on file-path).
// Live F5OS-C 1.8.2 requires file-path="diags/shared/" for QKViews even though they live under diags/shared/qkview/.
func SplitDownloadPath(remotePath string) (filePath, fileName string, err error) {
	if err := validateVirtualPath(remotePath); err != nil {
		return "", "", err
	}
	clean := path.Clean(strings.TrimSpace(remotePath))
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." {
		return "", "", fmt.Errorf("invalid remote file path %q", remotePath)
	}

	if !strings.Contains(clean, "/") {
		// Bare filename: default QKView archives to diags/shared/
		lower := strings.ToLower(clean)
		if strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") {
			return "diags/shared/", NormalizeQKViewFilename(clean), nil
		}
		return "", "", fmt.Errorf("remote file %q must include a virtual directory prefix (e.g. diags/shared/qkview/, configs/, images/)", remotePath)
	}

	dir := path.Dir(clean)
	base := path.Base(clean)
	if base == "" || base == "." || base == "/" {
		return "", "", fmt.Errorf("invalid remote file path %q", remotePath)
	}

	lowerDir := strings.ToLower(dir)
	switch {
	case lowerDir == "diags/shared/qkview":
		return "diags/shared/", NormalizeQKViewFilename(base), nil
	case lowerDir == "diags/shared":
		return "diags/shared/", NormalizeQKViewFilename(base), nil
	case lowerDir == "configs":
		return "configs/", base, nil
	case lowerDir == "images":
		return "images/", base, nil
	default:
		return dir + "/", base, nil
	}
}

// MapSCPUploadDest translates an F5OS virtual upload directory to the case-sensitive SCP sink target.
// Live F5OS-C 1.8.2 VELOS Partitions require UPPERCASE "IMAGES" (lowercase "images" returns Permission denied).
func MapSCPUploadDest(destDir, role string) string {
	trimmed := strings.TrimSpace(destDir)
	clean := strings.Trim(path.Clean(trimmed), "/")
	lower := strings.ToLower(clean)

	if trimmed == "" || clean == "." {
		if role == RoleVELOSPartition || role == "" {
			return "IMAGES"
		}
		return "images/staging"
	}
	if lower == "images" || (role == RoleVELOSPartition && lower == "images/tenant") {
		if role == RoleVELOSPartition || role == "" {
			return "IMAGES"
		}
	}
	return clean
}

// MapSCPDownloadPath translates a user-supplied F5OS remote path to the case-sensitive SCP source path.
// Live F5OS-C 1.8.2 requires lowercase "diags/shared/qkview/<name>" (uppercase DIAGS/ returns Permission denied).
func MapSCPDownloadPath(remotePath string) (string, error) {
	if err := validateVirtualPath(remotePath); err != nil {
		return "", err
	}
	clean := strings.TrimPrefix(path.Clean(strings.TrimSpace(remotePath)), "/")
	if clean == "" || clean == "." {
		return "", fmt.Errorf("invalid remote SCP path %q", remotePath)
	}
	lower := strings.ToLower(clean)
	if !strings.Contains(clean, "/") {
		if strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") {
			return "diags/shared/qkview/" + NormalizeQKViewFilename(clean), nil
		}
		return clean, nil
	}
	dir := path.Dir(clean)
	base := path.Base(clean)
	lowerDir := strings.ToLower(dir)
	if lowerDir == "diags/shared/qkview" {
		return "diags/shared/qkview/" + NormalizeQKViewFilename(base), nil
	}
	if lowerDir == "diags/shared" && (strings.HasSuffix(strings.ToLower(base), ".tgz") || strings.HasSuffix(strings.ToLower(base), ".tar.gz")) {
		return "diags/shared/qkview/" + NormalizeQKViewFilename(base), nil
	}
	return clean, nil
}

// UploadFile uploads a local file to F5OS using the 2-step RESTCONF protocol:
//  1. Compute streaming SHA-512 & size and POST .../start-upload to obtain upload-id.
//  2. Stream multipart/form-data via io.Pipe to POST .../upload-image with file-upload-id header.
//
// Files are streamed directly from disk without buffering the file in RAM.
func (c *Client) UploadFile(ctx context.Context, localPath, destDir, role string, progressCb func(transferred, total int64)) (string, error) {
	f, err := os.Open(localPath)
	if err != nil {
		return "", fmt.Errorf("failed to open local file %s: %w", localPath, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("failed to stat local file %s: %w", localPath, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("local path %s is not a regular file", localPath)
	}
	fileSize := st.Size()
	baseName := filepath.Base(localPath)

	// Streaming SHA-512 calculation (zero full-file RAM buffering).
	hasher := sha512.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", fmt.Errorf("failed computing SHA-512 for %s: %w", localPath, err)
	}
	sha512Hex := hex.EncodeToString(hasher.Sum(nil))

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("failed rewinding file %s: %w", localPath, err)
	}

	var filePath string
	if strings.TrimSpace(destDir) != "" {
		filePath, err = NormalizeUploadDir(destDir)
		if err != nil {
			return "", err
		}
	} else {
		detectedRole := role
		if detectedRole == "" {
			if info, readyErr := c.Ready(ctx); readyErr == nil && info != nil {
				detectedRole = info.Role
			}
		}
		filePath = DefaultUploadDir(detectedRole, baseName)
	}

	// Step 1: Reserve upload job and acquire upload-id.
	metaPayload := map[string]any{
		"f5-file-upload-meta-data:size":      fileSize,
		"f5-file-upload-meta-data:name":      baseName,
		"f5-file-upload-meta-data:file-path": filePath,
		"f5-file-upload-meta-data:sha512sum": sha512Hex,
	}
	status, body, err := c.doYangJSON(ctx, http.MethodPost, "f5-utils-file-transfer:file/f5-file-upload-meta-data:upload/start-upload", metaPayload)
	if err != nil {
		return "", fmt.Errorf("F5OS start-upload failed: %w", err)
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return "", fmt.Errorf("F5OS start-upload returned HTTP %d: %s", status, summarizeRestconfError(body))
	}

	var startResp struct {
		Output struct {
			UploadID string `json:"upload-id"`
		} `json:"f5-file-upload-meta-data:output"`
	}
	if err := json.Unmarshal(body, &startResp); err != nil {
		return "", fmt.Errorf("failed decoding F5OS start-upload response: %w", err)
	}
	uploadID := strings.TrimSpace(startResp.Output.UploadID)
	if uploadID == "" {
		return "", fmt.Errorf("F5OS start-upload response missing upload-id: %s", summarizeRestconfError(body))
	}

	// Step 2: Stream multipart/form-data to upload-image via io.Pipe.
	tok, err := c.ensureAuthToken(ctx)
	if err != nil {
		return "", err
	}

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()

	writeErrCh := make(chan error, 1)
	go func() {
		defer close(writeErrCh)
		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename=%q`, baseName))
		hdr.Set("Content-Type", "application/octet-stream")
		part, pErr := mw.CreatePart(hdr)
		if pErr != nil {
			_ = pw.CloseWithError(pErr)
			writeErrCh <- pErr
			return
		}

		buf := make([]byte, 64*1024)
		var transferred int64
		for {
			if ctx.Err() != nil {
				_ = pw.CloseWithError(ctx.Err())
				writeErrCh <- ctx.Err()
				return
			}
			n, rErr := f.Read(buf)
			if n > 0 {
				if _, wErr := part.Write(buf[:n]); wErr != nil {
					_ = pw.CloseWithError(wErr)
					writeErrCh <- wErr
					return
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
				_ = pw.CloseWithError(rErr)
				writeErrCh <- rErr
				return
			}
		}

		if cErr := mw.Close(); cErr != nil {
			_ = pw.CloseWithError(cErr)
			writeErrCh <- cErr
			return
		}
		_ = pw.Close()
		writeErrCh <- nil
	}()

	uploadURL := c.DataURL("openconfig-system:system/f5-image-upload:image/upload-image")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, pr)
	if err != nil {
		_ = pr.Close()
		<-writeErrCh
		return "", err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/yang-data+json, application/json, */*")
	req.Header.Set("User-Agent", client.DefaultUserAgent)
	req.Header.Set("file-upload-id", uploadID)
	if tok != "" {
		req.Header.Set("X-Auth-Token", tok)
	}

	resp, doErr := c.HTTPClient.Do(req)
	_ = pr.Close()
	pipeErr := <-writeErrCh
	if doErr != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("F5OS upload-image request failed: %w", doErr)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if pipeErr != nil {
		return "", fmt.Errorf("F5OS upload stream interrupted: %w", pipeErr)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("F5OS upload-image failed with HTTP %d: %s", resp.StatusCode, summarizeRestconfError(respBody))
	}

	if err := checkUploadResponsePayload(respBody); err != nil {
		return "", err
	}

	return filePath + baseName, nil
}

func checkUploadResponsePayload(body []byte) error {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil
	}
	var parsed struct {
		Errors    any    `json:"ietf-restconf:errors"`
		ResultTag string `json:"result-tag"`
		ErrorMsg  string `json:"error-message"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return nil
	}
	if parsed.Errors != nil || parsed.ErrorMsg != "" {
		return fmt.Errorf("F5OS upload-image reported error: %s", summarizeRestconfError(body))
	}
	if parsed.ResultTag != "" && !strings.Contains(strings.ToLower(parsed.ResultTag), "success") {
		return fmt.Errorf("F5OS upload-image unexpected result-tag %q", parsed.ResultTag)
	}
	return nil
}

// DownloadFile downloads a remote file via RESTCONF start-download (multipart/form-data),
// applying smart path splitting (e.g. diags/shared/qkview/<name> -> file-path="diags/shared/", file-name="<name>").
func (c *Client) DownloadFile(ctx context.Context, remotePath, localDest string, progressCb func(transferred, total int64)) (string, error) {
	filePath, fileName, err := SplitDownloadPath(remotePath)
	if err != nil {
		return "", err
	}
	return c.downloadViaStartDownload(ctx, filePath, fileName, localDest, progressCb)
}

func (c *Client) downloadViaStartDownload(ctx context.Context, filePath, fileName, localDest string, progressCb func(transferred, total int64)) (string, error) {
	if !strings.HasSuffix(filePath, "/") {
		filePath += "/"
	}

	cleanLocal := filepath.Clean(localDest)
	if fi, err := os.Stat(cleanLocal); err == nil && fi.IsDir() {
		cleanLocal = filepath.Join(cleanLocal, fileName)
	} else if strings.HasSuffix(localDest, string(filepath.Separator)) || strings.HasSuffix(localDest, "/") {
		cleanLocal = filepath.Join(cleanLocal, fileName)
	}
	destDir := filepath.Dir(cleanLocal)
	if destDir != "." && destDir != "" {
		if err := os.MkdirAll(destDir, 0750); err != nil {
			return "", fmt.Errorf("failed to create destination directory: %w", err)
		}
	}

	// Build small multipart/form-data payload (mandatory on live F5OS; JSON returns HTTP 500).
	var formBuf bytes.Buffer
	mw := multipart.NewWriter(&formBuf)
	if err := mw.WriteField("file-name", fileName); err != nil {
		return "", err
	}
	if err := mw.WriteField("file-path", filePath); err != nil {
		return "", err
	}
	if err := mw.Close(); err != nil {
		return "", err
	}

	resp, err := c.doRequest(
		ctx,
		http.MethodPost,
		"f5-utils-file-transfer:file/f5-file-download:download-file/f5-file-download:start-download",
		formBuf.Bytes(),
		mw.FormDataContentType(),
		"*/*",
		nil,
	)
	if err != nil {
		return "", fmt.Errorf("F5OS start-download request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		return "", fmt.Errorf("F5OS start-download failed with HTTP %d: %s", resp.StatusCode, summarizeRestconfError(errBody))
	}

	// Guard against F5OS returning HTTP 200 with an embedded RESTCONF JSON error body.
	respCT := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(respCT, "yang-data+json") || strings.Contains(respCT, "problem+json") ||
		(strings.Contains(respCT, "application/json") && !strings.HasSuffix(strings.ToLower(fileName), ".json")) {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		return "", fmt.Errorf("F5OS start-download returned JSON error payload: %s", summarizeRestconfError(errBody))
	}

	tmpDir := destDir
	if tmpDir == "" {
		tmpDir = "."
	}
	tmpFile, err := os.CreateTemp(tmpDir, ".myf5-f5os-*.part")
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

	totalSize := resp.ContentLength
	buf := make([]byte, 64*1024)
	var transferred int64

	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := tmpFile.Write(buf[:n]); wErr != nil {
				return "", fmt.Errorf("failed writing downloaded data: %w", wErr)
			}
			transferred += int64(n)
			if progressCb != nil {
				progressCb(transferred, totalSize)
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			return "", fmt.Errorf("failed reading download stream: %w", rErr)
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

// ListFiles lists files in an F5OS virtual directory via POST .../f5-utils-file-transfer:file/list.
// HTTP 204 (empty directory) returns an empty slice.
// Entries containing "cannot access" or "No such file" return ErrRemotePathNotFound.
func (c *Client) ListFiles(ctx context.Context, dirPath string) ([]FileEntry, error) {
	dir := strings.TrimSpace(dirPath)
	if dir == "" {
		dir = "images"
	}
	if err := validateVirtualPath(dir); err != nil {
		return nil, err
	}
	dir = strings.TrimPrefix(path.Clean(dir), "/")

	payload := map[string]string{
		"f5-utils-file-transfer:path": dir,
	}
	status, body, err := c.doYangJSON(ctx, http.MethodPost, "f5-utils-file-transfer:file/list", payload)
	if err != nil {
		return nil, fmt.Errorf("F5OS file/list failed for %q: %w", dir, err)
	}
	if status == http.StatusNoContent {
		return []FileEntry{}, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("F5OS file/list for %q returned HTTP %d: %s", dir, status, summarizeRestconfError(body))
	}

	var parsed struct {
		Output struct {
			Entries []FileEntry `json:"entries"`
		} `json:"f5-utils-file-transfer:output"`
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return []FileEntry{}, nil
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("failed decoding F5OS file/list response: %w", err)
	}

	var out []FileEntry
	for _, entry := range parsed.Output.Entries {
		lower := strings.ToLower(entry.Name)
		if strings.Contains(lower, "cannot access") || strings.Contains(lower, "no such file") {
			return nil, fmt.Errorf("%w: %s (%s)", ErrRemotePathNotFound, dir, strings.TrimSpace(entry.Name))
		}
		if strings.TrimSpace(entry.Name) != "" {
			out = append(out, entry)
		}
	}
	return out, nil
}

// ListTenantImages lists tenant images via GET .../f5-tenant-images:images.
func (c *Client) ListTenantImages(ctx context.Context) ([]TenantImage, error) {
	status, body, err := c.doYangJSON(ctx, http.MethodGet, "f5-tenant-images:images", nil)
	if err != nil {
		return nil, fmt.Errorf("F5OS tenant images request failed: %w", err)
	}
	if status == http.StatusNoContent {
		return []TenantImage{}, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("F5OS tenant images returned HTTP %d: %s", status, summarizeRestconfError(body))
	}

	var parsed struct {
		Images struct {
			Image []TenantImage `json:"image"`
		} `json:"f5-tenant-images:images"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("failed decoding F5OS tenant images response: %w", err)
	}
	if parsed.Images.Image == nil {
		return []TenantImage{}, nil
	}
	return parsed.Images.Image, nil
}

// RemoveTenantImage removes a tenant image via POST .../f5-tenant-images:images/remove.
func (c *Client) RemoveTenantImage(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("tenant image name cannot be empty")
	}
	if err := validateVirtualPath(name); err != nil {
		return err
	}
	payload := map[string]string{
		"f5-tenant-images:name": name,
	}
	status, body, err := c.doYangJSON(ctx, http.MethodPost, "f5-tenant-images:images/remove", payload)
	if err != nil {
		return fmt.Errorf("F5OS remove tenant image failed: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("F5OS remove tenant image returned HTTP %d: %s", status, summarizeRestconfError(body))
	}
	return nil
}

// RemoveSystemImage removes a platform ISO via POST .../openconfig-system:system/f5-system-image:image/remove.
func (c *Client) RemoveSystemImage(ctx context.Context, version string) error {
	version = strings.TrimSpace(version)
	if version == "" {
		return errors.New("system image ISO version cannot be empty")
	}
	if err := validateVirtualPath(version); err != nil {
		return err
	}
	payload := map[string]string{
		"f5-system-image:iso": version,
	}
	status, body, err := c.doYangJSON(ctx, http.MethodPost, "openconfig-system:system/f5-system-image:image/remove", payload)
	if err != nil {
		return fmt.Errorf("F5OS remove system image failed: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("F5OS remove system image returned HTTP %d: %s", status, summarizeRestconfError(body))
	}
	return nil
}

// DeleteFile deletes a file via POST .../f5-utils-file-transfer:file/delete.
// Live F5OS restricts this endpoint exclusively to configs/ and diags/shared/ paths.
func (c *Client) DeleteFile(ctx context.Context, remotePath string) error {
	if err := validateVirtualPath(remotePath); err != nil {
		return err
	}
	clean := strings.TrimPrefix(path.Clean(strings.TrimSpace(remotePath)), "/")
	if !strings.HasPrefix(clean, "configs/") && !strings.HasPrefix(clean, "diags/shared/") {
		return fmt.Errorf("F5OS file/delete only supports paths under configs/ or diags/shared/ (got %q)", remotePath)
	}
	payload := map[string]string{
		"f5-utils-file-transfer:file-name": clean,
	}
	status, body, err := c.doYangJSON(ctx, http.MethodPost, "f5-utils-file-transfer:file/delete", payload)
	if err != nil {
		return fmt.Errorf("F5OS file/delete failed: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("F5OS file/delete returned HTTP %d: %s", status, summarizeRestconfError(body))
	}
	return nil
}

func cloneBytes(src []byte) []byte {
	if len(src) == 0 {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}

func newClientFromTransferOptions(host string, opts TransferOptions) (*Client, error) {
	return NewClientWithOptions(ClientOptions{
		Host:           host,
		Port:           opts.Port,
		Username:       opts.Username,
		Password:       opts.Password,
		PasswordBytes:  cloneBytes(opts.PasswordBytes),
		SkipTLSVerify:  opts.SkipTLSVerify,
		CACertPath:     opts.CACertPath,
		TLSPinSHA256:   opts.TLSPinSHA256,
		ClientCertPath: opts.ClientCertPath,
		ClientKeyPath:  opts.ClientKeyPath,
		Timeout:        opts.Timeout,
		HTTPClient:     opts.HTTPClient,
	})
}

func newSCPOptionsFromTransfer(host string, opts TransferOptions) SCPOptions {
	return SCPOptions{
		Host:                  host,
		Port:                  opts.SSHPort,
		Username:              opts.Username,
		Password:              opts.Password,
		PasswordBytes:         cloneBytes(opts.PasswordBytes),
		KeyPath:               opts.IdentityFile,
		Passphrase:            opts.SSHPassphrase,
		PassphraseBytes:       cloneBytes(opts.SSHPassphraseBytes),
		KnownHostsPath:        opts.KnownHostsPath,
		InsecureIgnoreHostKey: opts.InsecureIgnoreHostKey,
		HostKeyCallback:       opts.HostKeyCallback,
		Timeout:               opts.Timeout,
	}
}

// PushFileWithFailover uploads a local file to F5OS via RESTCONF (primary) or legacy SCP (failover).
func PushFileWithFailover(
	ctx context.Context,
	host, localPath string,
	opts TransferOptions,
	logFn FailoverLogger,
	progressCb func(transferred, total int64),
) (string, TransferMethod, error) {
	method := opts.Method
	if method == "" {
		method = MethodAuto
	}

	runREST := func() (string, error) {
		c, err := newClientFromTransferOptions(host, opts)
		if err != nil {
			return "", err
		}
		defer c.Zero()
		return c.UploadFile(ctx, localPath, opts.DestDir, opts.Role, progressCb)
	}
	runSCP := func() (string, error) {
		scpOpts := newSCPOptionsFromTransfer(host, opts)
		defer scpOpts.Zero()
		return SCPUpload(ctx, localPath, opts.DestDir, opts.Role, scpOpts, progressCb)
	}

	switch method {
	case MethodREST:
		p, err := runREST()
		return p, MethodREST, err
	case MethodSCP:
		p, err := runSCP()
		return p, MethodSCP, err
	case MethodAuto:
		hasRestAuth := opts.Password != "" || len(opts.PasswordBytes) > 0 || opts.ClientCertPath != ""
		trySCPFirst := opts.IdentityFile != "" && !hasRestAuth
		if trySCPFirst {
			p, scpErr := runSCP()
			if scpErr == nil || ctx.Err() != nil {
				return p, MethodSCP, scpErr
			}
			if logFn != nil {
				logFn("SCP upload failed (%v). Falling back to RESTCONF...", scpErr)
			}
			p2, restErr := runREST()
			if restErr == nil {
				return p2, MethodREST, nil
			}
			return "", MethodAuto, fmt.Errorf("both F5OS upload methods failed:\n  1. SCP: %v\n  2. RESTCONF: %v", scpErr, restErr)
		}

		p, restErr := runREST()
		if restErr == nil || ctx.Err() != nil {
			return p, MethodREST, restErr
		}
		if logFn != nil {
			logFn("RESTCONF upload failed (%v). Falling back to legacy SCP...", restErr)
		}
		p2, scpErr := runSCP()
		if scpErr == nil {
			return p2, MethodSCP, nil
		}
		return "", MethodAuto, fmt.Errorf("both F5OS upload methods failed:\n  1. RESTCONF: %v\n  2. SCP: %v", restErr, scpErr)
	default:
		return "", method, fmt.Errorf("unsupported F5OS transfer method %q (supported: auto, rest, scp)", method)
	}
}

// DownloadFileWithFailover downloads a remote F5OS file via RESTCONF start-download (primary) or legacy SCP (failover).
func DownloadFileWithFailover(
	ctx context.Context,
	host, remotePath, localDest string,
	opts TransferOptions,
	logFn FailoverLogger,
	progressCb func(transferred, total int64),
) (string, TransferMethod, error) {
	method := opts.Method
	if method == "" {
		method = MethodAuto
	}

	runREST := func() (string, error) {
		c, err := newClientFromTransferOptions(host, opts)
		if err != nil {
			return "", err
		}
		defer c.Zero()
		return c.DownloadFile(ctx, remotePath, localDest, progressCb)
	}
	runSCP := func() (string, error) {
		scpOpts := newSCPOptionsFromTransfer(host, opts)
		defer scpOpts.Zero()
		return SCPDownload(ctx, remotePath, localDest, scpOpts, progressCb)
	}

	switch method {
	case MethodREST:
		p, err := runREST()
		return p, MethodREST, err
	case MethodSCP:
		p, err := runSCP()
		return p, MethodSCP, err
	case MethodAuto:
		hasRestAuth := opts.Password != "" || len(opts.PasswordBytes) > 0 || opts.ClientCertPath != ""
		trySCPFirst := opts.IdentityFile != "" && !hasRestAuth
		if trySCPFirst {
			p, scpErr := runSCP()
			if scpErr == nil || ctx.Err() != nil {
				return p, MethodSCP, scpErr
			}
			if logFn != nil {
				logFn("SCP download failed (%v). Falling back to RESTCONF...", scpErr)
			}
			p2, restErr := runREST()
			if restErr == nil {
				return p2, MethodREST, nil
			}
			return "", MethodAuto, fmt.Errorf("both F5OS download methods failed:\n  1. SCP: %v\n  2. RESTCONF: %v", scpErr, restErr)
		}

		p, restErr := runREST()
		if restErr == nil || ctx.Err() != nil {
			return p, MethodREST, restErr
		}
		if logFn != nil {
			logFn("RESTCONF download failed (%v). Falling back to legacy SCP...", restErr)
		}
		p2, scpErr := runSCP()
		if scpErr == nil {
			return p2, MethodSCP, nil
		}
		return "", MethodAuto, fmt.Errorf("both F5OS download methods failed:\n  1. RESTCONF: %v\n  2. SCP: %v", restErr, scpErr)
	default:
		return "", method, fmt.Errorf("unsupported F5OS transfer method %q (supported: auto, rest, scp)", method)
	}
}

// DownloadQKViewWithFailover downloads a QKView via RESTCONF start-download (file-path=diags/shared/)
// with automatic failover to legacy SCP (diags/shared/qkview/<barename>).
func DownloadQKViewWithFailover(
	ctx context.Context,
	host, remoteFilename, localDest string,
	opts TransferOptions,
	logFn FailoverLogger,
	progressCb func(transferred, total int64),
) (string, TransferMethod, error) {
	bare := NormalizeQKViewFilename(remoteFilename)
	if err := ValidateQKViewFilename(bare); err != nil {
		return "", opts.Method, err
	}
	return DownloadFileWithFailover(ctx, host, "diags/shared/qkview/"+bare, localDest, opts, logFn, progressCb)
}
