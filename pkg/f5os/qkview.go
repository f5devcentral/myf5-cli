package f5os

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const qkviewBasePath = "openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview"

var validQKViewNameRe = regexp.MustCompile(`^[a-zA-Z0-9_\-\.]+$`)

// QKViewCaptureOptions configures F5OS QKView generation via POST .../qkview:capture.
type QKViewCaptureOptions struct {
	Filename     string
	ExcludeCores bool
	MaxFileSize  int // MB (optional; omitted if <= 0)
	MaxCoreSize  int // MB (optional; omitted if <= 0)
	Timeout      int // seconds (optional; omitted if <= 0)
}

// QKViewStatus represents the JSON object embedded in f5-system-diagnostics-qkview:status output.result.
type QKViewStatus struct {
	Busy     bool   `json:"Busy"`
	Percent  int    `json:"Percent"`
	Status   string `json:"Status"`
	Message  string `json:"Message"`
	Filename string `json:"Filename"`
}

// QKViewEntry represents a diagnostic QKView file present on the F5OS appliance.
type QKViewEntry struct {
	Filename string `json:"filename"`
	RawName  string `json:"rawName,omitempty"`
	Date     string `json:"date,omitempty"`
	Size     int64  `json:"size,omitempty"`
}

type qkviewRPCEnvelope struct {
	Output struct {
		Result    string `json:"result"`
		ResultInt int    `json:"resultint"`
	} `json:"f5-system-diagnostics-qkview:output"`
}

// NormalizeQKViewFilename strips any partition prefix (e.g. "partition2-2:") and virtual directory
// prefix (e.g. "diags/shared/qkview/") to yield the bare QKView filename required by delete and start-download.
func NormalizeQKViewFilename(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.TrimPrefix(s, "/")
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.TrimSpace(s)
}

// ValidateQKViewFilename ensures a QKView filename contains no path traversal or shell characters.
func ValidateQKViewFilename(filename string) error {
	if filename == "" {
		return errors.New("qkview filename cannot be empty")
	}
	if strings.Contains(filename, "..") {
		return fmt.Errorf("invalid qkview filename %q: path traversal ('..') is prohibited", filename)
	}
	if !validQKViewNameRe.MatchString(filename) {
		return fmt.Errorf("invalid qkview filename %q: only alphanumeric, '_', '-', and '.' characters are allowed", filename)
	}
	return nil
}

// CaptureQKView starts an asynchronous F5OS QKView diagnostic capture and returns the target filename.
func (c *Client) CaptureQKView(ctx context.Context, opts QKViewCaptureOptions) (string, error) {
	filename := strings.TrimSpace(opts.Filename)
	if filename == "" {
		cleanHost := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '_'
		}, c.Host)
		filename = fmt.Sprintf("f5os_qkview_%s_%s.tgz", cleanHost, time.Now().UTC().Format("20060102T150405Z"))
	} else {
		filename = NormalizeQKViewFilename(filename)
		lower := strings.ToLower(filename)
		if !strings.HasSuffix(lower, ".tgz") && !strings.HasSuffix(lower, ".tar.gz") {
			filename += ".tgz"
		}
	}

	if err := ValidateQKViewFilename(filename); err != nil {
		return "", err
	}

	payload := map[string]any{
		"f5-system-diagnostics-qkview:filename": filename,
	}
	if opts.ExcludeCores {
		payload["f5-system-diagnostics-qkview:exclude-cores"] = true
	}
	if opts.MaxFileSize > 0 {
		payload["f5-system-diagnostics-qkview:maxfilesize"] = opts.MaxFileSize
	}
	if opts.MaxCoreSize > 0 {
		payload["f5-system-diagnostics-qkview:maxcoresize"] = opts.MaxCoreSize
	}
	if opts.Timeout > 0 {
		payload["f5-system-diagnostics-qkview:timeout"] = opts.Timeout
	}

	status, body, err := c.doYangJSON(ctx, http.MethodPost, qkviewBasePath+"/f5-system-diagnostics-qkview:capture", payload)
	if err != nil {
		return "", fmt.Errorf("F5OS qkview capture request failed: %w", err)
	}
	if status != http.StatusOK && status != http.StatusCreated && status != http.StatusAccepted {
		return "", fmt.Errorf("F5OS qkview capture failed with HTTP %d: %s", status, summarizeRestconfError(body))
	}

	var env qkviewRPCEnvelope
	if len(body) > 0 && json.Unmarshal(body, &env) == nil {
		if env.Output.ResultInt != 0 {
			msg := strings.TrimSpace(env.Output.Result)
			if msg == "" {
				msg = fmt.Sprintf("resultint=%d", env.Output.ResultInt)
			}
			return "", fmt.Errorf("F5OS qkview capture rejected (%d): %s", env.Output.ResultInt, msg)
		}
	}
	return filename, nil
}

// GetQKViewStatus polls POST .../f5-system-diagnostics-qkview:status (never GET .../state,
// which times out on live F5OS-C 1.8.2) and parses the embedded JSON status string.
func (c *Client) GetQKViewStatus(ctx context.Context) (*QKViewStatus, error) {
	status, body, err := c.doYangJSON(ctx, http.MethodPost, qkviewBasePath+"/f5-system-diagnostics-qkview:status", nil)
	if err != nil {
		return nil, fmt.Errorf("F5OS qkview status request failed: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("F5OS qkview status failed with HTTP %d: %s", status, summarizeRestconfError(body))
	}

	var env qkviewRPCEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("failed decoding F5OS qkview status envelope: %w", err)
	}
	if env.Output.ResultInt != 0 {
		return nil, fmt.Errorf("F5OS qkview status returned error (%d): %s", env.Output.ResultInt, strings.TrimSpace(env.Output.Result))
	}

	inner := strings.TrimSpace(env.Output.Result)
	if inner == "" {
		return &QKViewStatus{}, nil
	}
	var st QKViewStatus
	if err := json.Unmarshal([]byte(inner), &st); err != nil {
		return nil, fmt.Errorf("failed decoding F5OS qkview status payload %q: %w", inner, err)
	}
	return &st, nil
}

// CancelQKView cancels an in-progress QKView capture via POST .../f5-system-diagnostics-qkview:cancel.
func (c *Client) CancelQKView(ctx context.Context) error {
	status, body, err := c.doYangJSON(ctx, http.MethodPost, qkviewBasePath+"/f5-system-diagnostics-qkview:cancel", nil)
	if err != nil {
		return fmt.Errorf("F5OS qkview cancel failed: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("F5OS qkview cancel returned HTTP %d: %s", status, summarizeRestconfError(body))
	}
	return nil
}

// WaitForQKView polls POST .../qkview:status until collection completes or fails.
// If ctx is cancelled while a capture is running, WaitForQKView sends a best-effort
// POST .../qkview:cancel using a 5-second background context before returning ctx.Err().
func (c *Client) WaitForQKView(ctx context.Context, pollInterval time.Duration, progressCb func(QKViewStatus)) (*QKViewStatus, error) {
	if pollInterval <= 0 {
		pollInterval = c.PollInterval
	}
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}

	cancelBestEffort := func() {
		cancelCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.CancelQKView(cancelCtx)
	}

	wasBusy := false
	idlePolls := 0

	checkOnce := func() (*QKViewStatus, bool, error) {
		st, err := c.GetQKViewStatus(ctx)
		if err != nil {
			if ctx.Err() != nil {
				if wasBusy {
					cancelBestEffort()
				}
				return nil, true, ctx.Err()
			}
			return nil, true, err
		}
		if st.Busy {
			wasBusy = true
		}
		if progressCb != nil {
			progressCb(*st)
		}
		if !st.Busy {
			lower := strings.ToLower(strings.TrimSpace(st.Status))
			switch lower {
			case "complete", "completed", "success", "succeeded", "done":
				return st, true, nil
			case "failed", "error", "aborted", "cancelled", "canceled":
				msg := strings.TrimSpace(st.Message)
				if msg == "" {
					msg = st.Status
				}
				return st, true, fmt.Errorf("F5OS qkview capture failed: %s", msg)
			}
			if st.Percent >= 100 || wasBusy {
				return st, true, nil
			}
			idlePolls++
			if idlePolls >= 5 {
				return st, true, nil
			}
		}
		return st, false, nil
	}

	if st, done, err := checkOnce(); done {
		return st, err
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if wasBusy {
				cancelBestEffort()
			}
			return nil, ctx.Err()
		case <-ticker.C:
			if st, done, err := checkOnce(); done {
				return st, err
			}
		}
	}
}

// ListQKViews lists QKViews stored in diags/shared/qkview using the fast file/list endpoint.
// HTTP 204 and "cannot access" / "No such file" entries are treated as an empty list.
func (c *Client) ListQKViews(ctx context.Context) ([]QKViewEntry, error) {
	files, err := c.ListFiles(ctx, "diags/shared/qkview")
	if err != nil {
		if errors.Is(err, ErrRemotePathNotFound) {
			return []QKViewEntry{}, nil
		}
		return nil, err
	}
	entries := make([]QKViewEntry, 0, len(files))
	for _, f := range files {
		bare := NormalizeQKViewFilename(f.Name)
		if bare == "" {
			continue
		}
		entries = append(entries, QKViewEntry{
			Filename: bare,
			RawName:  f.Name,
			Date:     f.Date,
		})
	}
	return entries, nil
}

// ListQKViewsRPC lists QKViews via POST .../f5-system-diagnostics-qkview:list,
// stripping any partition prefix (such as "partition2-2:") when populating Filename.
func (c *Client) ListQKViewsRPC(ctx context.Context) ([]QKViewEntry, error) {
	status, body, err := c.doYangJSON(ctx, http.MethodPost, qkviewBasePath+"/f5-system-diagnostics-qkview:list", nil)
	if err != nil {
		return nil, fmt.Errorf("F5OS qkview list RPC failed: %w", err)
	}
	if status == http.StatusNoContent {
		return []QKViewEntry{}, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("F5OS qkview list RPC returned HTTP %d: %s", status, summarizeRestconfError(body))
	}

	var env qkviewRPCEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("failed decoding F5OS qkview list envelope: %w", err)
	}
	if env.Output.ResultInt != 0 {
		return nil, fmt.Errorf("F5OS qkview list RPC error (%d): %s", env.Output.ResultInt, strings.TrimSpace(env.Output.Result))
	}

	inner := strings.TrimSpace(env.Output.Result)
	if inner == "" {
		return []QKViewEntry{}, nil
	}
	var payload struct {
		Qkviews []struct {
			Filename string `json:"Filename"`
			Date     string `json:"Date"`
			Size     int64  `json:"Size"`
		} `json:"Qkviews"`
	}
	if err := json.Unmarshal([]byte(inner), &payload); err != nil {
		return nil, fmt.Errorf("failed decoding F5OS qkview list payload: %w", err)
	}

	out := make([]QKViewEntry, 0, len(payload.Qkviews))
	for _, q := range payload.Qkviews {
		out = append(out, QKViewEntry{
			Filename: NormalizeQKViewFilename(q.Filename),
			RawName:  q.Filename,
			Date:     q.Date,
			Size:     q.Size,
		})
	}
	return out, nil
}

// DownloadQKView downloads a completed QKView using RESTCONF start-download with
// multipart/form-data and file-path=diags/shared/ (required by live F5OS-C 1.8.2),
// streaming directly to a 0600 file without buffering in memory.
func (c *Client) DownloadQKView(ctx context.Context, remoteFilename, localDest string, progressCb func(transferred, total int64)) (string, error) {
	bare := NormalizeQKViewFilename(remoteFilename)
	if err := ValidateQKViewFilename(bare); err != nil {
		return "", err
	}
	return c.downloadViaStartDownload(ctx, "diags/shared/", bare, localDest, progressCb)
}

// DeleteQKView deletes a QKView from the F5OS appliance via POST .../f5-system-diagnostics-qkview:delete.
// Any partition prefix (e.g. "partition2-2:") is stripped before sending.
func (c *Client) DeleteQKView(ctx context.Context, remoteFilename string) error {
	bare := NormalizeQKViewFilename(remoteFilename)
	if err := ValidateQKViewFilename(bare); err != nil {
		return err
	}
	payload := map[string]string{
		"f5-system-diagnostics-qkview:filename": bare,
	}
	status, body, err := c.doYangJSON(ctx, http.MethodPost, qkviewBasePath+"/f5-system-diagnostics-qkview:delete", payload)
	if err != nil {
		return fmt.Errorf("F5OS qkview delete failed: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("F5OS qkview delete returned HTTP %d: %s", status, summarizeRestconfError(body))
	}
	var env qkviewRPCEnvelope
	if len(body) > 0 && json.Unmarshal(body, &env) == nil && env.Output.ResultInt != 0 {
		return fmt.Errorf("F5OS qkview delete rejected (%d): %s", env.Output.ResultInt, strings.TrimSpace(env.Output.Result))
	}
	return nil
}
