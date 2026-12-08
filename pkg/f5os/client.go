package f5os

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"myf5-cli/pkg/auth"
	"myf5-cli/pkg/bigip"
	"myf5-cli/pkg/client"
)

const (
	// DefaultRestconfPort is the default F5OS RESTCONF port.
	DefaultRestconfPort = 8888
	// DefaultRestconfBasePath is the RESTCONF base path on port 8888.
	DefaultRestconfBasePath = "/restconf/data"

	// AltPort is the alternate HTTPS port supported by F5OS 1.8.0+ (/api/data parity).
	AltPort = 443
	// AltBasePath is the RESTCONF base path on port 443.
	AltBasePath = "/api/data"

	// DefaultSSHPort is the default SSH/SCP port for F5OS.
	DefaultSSHPort = 22

	// MediaTypeYangJSON is the required RESTCONF YANG JSON media type.
	MediaTypeYangJSON = "application/yang-data+json"

	// DefaultTimeout is the default HTTP client timeout accommodating large QKViews and ISOs.
	DefaultTimeout = 60 * time.Minute
)

// ErrTLSPinMismatch is returned when the server leaf certificate SHA-256 does not match the pinned fingerprint.
var ErrTLSPinMismatch = errors.New("TLS certificate SHA-256 pin mismatch")

// ClientOptions specifies connection, TLS verification, and authentication settings for an F5OS appliance.
// TLS verification is STRICT by default (SkipTLSVerify: false).
type ClientOptions struct {
	Host           string
	Port           int    // 0 = auto (try 8888 /restconf/data, fall back to 443 /api/data on connection error)
	BasePath       string // Optional override (defaults to /api/data on port 443, /restconf/data otherwise)
	Username       string
	Password       string
	PasswordBytes  []byte
	SkipTLSVerify  bool   // Explicit opt-in for unverified TLS; default false (strict)
	CACertPath     string // Optional custom PEM CA bundle path
	TLSPinSHA256   string // Optional exact leaf cert SHA-256 fingerprint (64 hex chars, optional colons / sha256: prefix)
	ClientCertPath string // Optional mTLS client certificate (PEM)
	ClientKeyPath  string // Optional mTLS client private key (PEM)
	Timeout        time.Duration
	PollInterval   time.Duration
	HTTPClient     *http.Client
}

// Client communicates with F5OS-A (rSeries) and F5OS-C (VELOS Controller / Chassis Partition) over RESTCONF.
type Client struct {
	Scheme           string
	Host             string
	Port             int
	BasePath         string
	autoPortFallback bool

	Username      string
	Password      string
	PasswordBytes []byte
	SkipTLSVerify bool
	CACertPath    string
	TLSPinSHA256  string

	PollInterval time.Duration
	HTTPClient   *http.Client

	authMu         sync.Mutex
	authToken      []byte
	loginFailedErr error
}

func isTruthyEnv(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// NormalizeTLSPin parses and validates a SHA-256 certificate fingerprint.
// It accepts plain 64-character hex or colon/space-separated hex, with an optional "sha256:" prefix.
func NormalizeTLSPin(raw string) ([32]byte, string, error) {
	var zero [32]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return zero, "", errors.New("TLS pin cannot be empty")
	}
	lower := strings.ToLower(s)
	lower = strings.TrimPrefix(lower, "sha256:")
	lower = strings.TrimPrefix(lower, "sha-256:")
	cleaned := strings.NewReplacer(":", "", " ", "", "-", "").Replace(lower)
	if len(cleaned) != 64 {
		return zero, "", fmt.Errorf("invalid TLS SHA-256 pin: expected 64 hex characters, got %d", len(cleaned))
	}
	decoded, err := hex.DecodeString(cleaned)
	if err != nil || len(decoded) != 32 {
		return zero, "", fmt.Errorf("invalid TLS SHA-256 pin: must be valid hexadecimal")
	}
	var out [32]byte
	copy(out[:], decoded)
	return out, cleaned, nil
}

// FormatCertFingerprintSHA256 returns the lowercase 64-hex SHA-256 fingerprint of a raw DER certificate.
func FormatCertFingerprintSHA256(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// BuildTLSConfig creates a hardened *tls.Config enforcing strict verification by default,
// supporting system CAs + MYF5_CA_BUNDLE/SSL_CERT_FILE, optional --ca-cert, optional --tls-pin
// exact leaf SHA-256 pinning, mTLS client certs, and explicit --insecure opt-in.
func BuildTLSConfig(opts ClientOptions) (*tls.Config, error) {
	var clientCerts []tls.Certificate
	if opts.ClientCertPath != "" || opts.ClientKeyPath != "" {
		if opts.ClientCertPath != "" {
			if _, err := bigip.ValidateCredentialFilePath(opts.ClientCertPath, "Client certificate"); err != nil {
				return nil, err
			}
		}
		if opts.ClientKeyPath != "" {
			if _, err := bigip.ValidateCredentialFilePath(opts.ClientKeyPath, "Client key"); err != nil {
				return nil, err
			}
		}
		cert, err := client.LoadClientCertificate(opts.ClientCertPath, opts.ClientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load client certificate: %w", err)
		}
		if cert != nil {
			clientCerts = append(clientCerts, *cert)
		}
	}

	cfg := client.SecureTLSConfigWithCerts(false, clientCerts...)

	if strings.TrimSpace(opts.CACertPath) != "" {
		cleanCA, err := bigip.ValidateCredentialFilePath(opts.CACertPath, "CA certificate")
		if err != nil {
			return nil, err
		}
		pemBytes, err := os.ReadFile(cleanCA)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate %s: %w", cleanCA, err)
		}
		pool := cfg.RootCAs
		if pool == nil {
			sysPool, sysErr := x509.SystemCertPool()
			if sysErr != nil || sysPool == nil {
				pool = x509.NewCertPool()
			} else {
				pool = sysPool
			}
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("failed to parse any valid PEM certificates from CA bundle %s", cleanCA)
		}
		cfg.RootCAs = pool
	}

	// Exact leaf certificate SHA-256 pinning takes precedence over SkipTLSVerify:
	// it allows authenticating self-signed appliances cryptographically without disabling verification.
	if strings.TrimSpace(opts.TLSPinSHA256) != "" {
		expectedPin, expectedHex, err := NormalizeTLSPin(opts.TLSPinSHA256)
		if err != nil {
			return nil, err
		}
		// Standard CA chain check is replaced by exact leaf SHA-256 verification.
		cfg.InsecureSkipVerify = true // #nosec G402 -- cryptographically verified by VerifyPeerCertificate exact SHA-256 leaf pin
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("%w: server presented no TLS certificate", ErrTLSPinMismatch)
			}
			actual := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(actual[:], expectedPin[:]) != 1 {
				return fmt.Errorf("%w: got %s, expected %s", ErrTLSPinMismatch, hex.EncodeToString(actual[:]), expectedHex)
			}
			return nil
		}
		return cfg, nil
	}

	skipTLS := opts.SkipTLSVerify
	if isTruthyEnv("MYF5_STRICT_APPLIANCE_TLS") {
		skipTLS = false
	}
	if skipTLS {
		cfg.InsecureSkipVerify = true // #nosec G402 -- explicit caller opt-in (--insecure) for ephemeral labs
	}

	return cfg, nil
}

// ParseHost parses and validates an F5OS host specification, reporting whether a port was explicitly provided.
func ParseHost(rawHost string, explicitPort int) (scheme, cleanHost string, port int, portExplicit bool, err error) {
	if explicitPort < 0 || explicitPort > 65535 {
		return "", "", 0, false, fmt.Errorf("invalid port %d: must be between 1 and 65535", explicitPort)
	}

	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return "", "", 0, false, errors.New("host cannot be empty")
	}

	// Check if rawHost itself embeds a port
	hostNoScheme := trimmed
	if idx := strings.Index(hostNoScheme, "://"); idx >= 0 {
		hostNoScheme = hostNoScheme[idx+3:]
	}
	hostNoScheme = strings.TrimRight(hostNoScheme, "/")
	embeddedPort := 0
	if _, pStr, splitErr := net.SplitHostPort(hostNoScheme); splitErr == nil {
		if p, atoiErr := strconv.Atoi(pStr); atoiErr == nil && p > 0 {
			embeddedPort = p
		}
	}

	defaultPort := DefaultRestconfPort
	if explicitPort > 0 {
		defaultPort = explicitPort
	}
	scheme, cleanHost, parsedPort, _, err := bigip.ParseAndValidateApplianceHost(rawHost, defaultPort)
	if err != nil {
		return "", "", 0, false, err
	}
	if scheme == "ssh" {
		scheme = "https"
	}

	if explicitPort > 0 {
		port = explicitPort
		portExplicit = true
	} else if embeddedPort > 0 {
		port = parsedPort
		portExplicit = true
	} else {
		port = DefaultRestconfPort
		portExplicit = false
	}

	return scheme, cleanHost, port, portExplicit, nil
}

// NewClientWithOptions creates a validated F5OS RESTCONF client with strict TLS by default.
func NewClientWithOptions(opts ClientOptions) (*Client, error) {
	username := strings.TrimSpace(opts.Username)
	if username == "" {
		username = "admin"
	}
	if err := bigip.ValidateApplianceUsername(username); err != nil {
		return nil, err
	}
	if opts.Password != "" {
		if err := bigip.ValidateAppliancePassword(opts.Password); err != nil {
			return nil, err
		}
	}
	if len(opts.PasswordBytes) > 0 {
		if err := bigip.ValidateAppliancePassword(string(opts.PasswordBytes)); err != nil {
			return nil, err
		}
	}

	scheme, cleanHost, port, portExplicit, err := ParseHost(opts.Host, opts.Port)
	if err != nil {
		return nil, err
	}

	basePath := strings.TrimSpace(opts.BasePath)
	if basePath == "" {
		if port == AltPort {
			basePath = AltBasePath
		} else {
			basePath = DefaultRestconfBasePath
		}
	} else {
		if !strings.HasPrefix(basePath, "/") {
			basePath = "/" + basePath
		}
		basePath = strings.TrimRight(basePath, "/")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	var normPin string
	if strings.TrimSpace(opts.TLSPinSHA256) != "" {
		_, normPin, err = NormalizeTLSPin(opts.TLSPinSHA256)
		if err != nil {
			return nil, err
		}
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		tlsCfg, tlsErr := BuildTLSConfig(opts)
		if tlsErr != nil {
			return nil, tlsErr
		}
		tr := client.NewProductionTransport(tlsCfg)
		// F5OS operations like qkview:list or upload-image finalization may take >30s before sending headers.
		tr.ResponseHeaderTimeout = 2 * time.Minute
		httpClient = &http.Client{
			Transport:     tr,
			Timeout:       timeout,
			CheckRedirect: client.SecureRedirectPolicy,
		}
	}

	var pwBytes []byte
	if len(opts.PasswordBytes) > 0 {
		pwBytes = make([]byte, len(opts.PasswordBytes))
		copy(pwBytes, opts.PasswordBytes)
	} else if opts.Password != "" {
		pwBytes = []byte(opts.Password)
	}

	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}

	return &Client{
		Scheme:           scheme,
		Host:             cleanHost,
		Port:             port,
		BasePath:         basePath,
		autoPortFallback: !portExplicit && opts.BasePath == "",
		Username:         username,
		Password:         opts.Password,
		PasswordBytes:    pwBytes,
		SkipTLSVerify:    opts.SkipTLSVerify,
		CACertPath:       opts.CACertPath,
		TLSPinSHA256:     normPin,
		PollInterval:     pollInterval,
		HTTPClient:       httpClient,
	}, nil
}

// Zero securely scrubs password and X-Auth-Token bytes from RAM and clears secret fields.
func (c *Client) Zero() {
	if c == nil {
		return
	}
	c.authMu.Lock()
	if len(c.authToken) > 0 {
		auth.ZeroBytes(c.authToken)
		c.authToken = nil
	}
	c.loginFailedErr = nil
	c.authMu.Unlock()

	if len(c.PasswordBytes) > 0 {
		auth.ZeroBytes(c.PasswordBytes)
		c.PasswordBytes = nil
	}
	c.Password = ""
}

// String implements fmt.Stringer with strict credential redaction.
func (c *Client) String() string {
	if c == nil {
		return "<nil>"
	}
	pw := "[REDACTED]"
	if c.Password == "" && len(c.PasswordBytes) == 0 {
		pw = "[EMPTY]"
	}
	c.authMu.Lock()
	tok := "[EMPTY]"
	if len(c.authToken) > 0 {
		tok = "[REDACTED]"
	}
	port := c.Port
	basePath := c.BasePath
	c.authMu.Unlock()
	return fmt.Sprintf("f5os.Client{Host: %q, Port: %d, BasePath: %q, Username: %q, Password: %s, AuthToken: %s}",
		c.Host, port, basePath, c.Username, pw, tok)
}

// GoString implements fmt.GoStringer with strict credential redaction.
func (c *Client) GoString() string {
	return c.String()
}

// BaseURL returns the scheme://host[:port] URL, bracketing IPv6 addresses.
func (c *Client) BaseURL() string {
	c.authMu.Lock()
	port := c.Port
	c.authMu.Unlock()
	return c.baseURLForPort(port)
}

func (c *Client) baseURLForPort(port int) string {
	scheme := c.Scheme
	if scheme == "" {
		scheme = "https"
	}
	host := c.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, port)
}

// DataURL builds the full RESTCONF data URL for a relative YANG path.
func (c *Client) DataURL(relPath string) string {
	c.authMu.Lock()
	port := c.Port
	basePath := c.BasePath
	c.authMu.Unlock()
	return c.dataURLFor(port, basePath, relPath)
}

func (c *Client) dataURLFor(port int, basePath, relPath string) string {
	if basePath == "" {
		basePath = DefaultRestconfBasePath
	}
	rel := strings.TrimPrefix(relPath, "/")
	if rel == "" {
		return c.baseURLForPort(port) + basePath
	}
	return c.baseURLForPort(port) + basePath + "/" + rel
}

func (c *Client) hasClientCert() bool {
	if c == nil || c.HTTPClient == nil {
		return false
	}
	if tr, ok := c.HTTPClient.Transport.(*http.Transport); ok && tr != nil && tr.TLSClientConfig != nil {
		return len(tr.TLSClientConfig.Certificates) > 0
	}
	return false
}

func (c *Client) hasPassword() bool {
	return len(c.PasswordBytes) > 0 || c.Password != ""
}

func (c *Client) setBasicAuthHeader(req *http.Request) {
	pwBytes := c.PasswordBytes
	if len(pwBytes) == 0 && c.Password != "" {
		pwBytes = []byte(c.Password)
	}
	if len(pwBytes) == 0 {
		return
	}
	buf := make([]byte, len(c.Username)+1+len(pwBytes))
	copy(buf, c.Username)
	buf[len(c.Username)] = ':'
	copy(buf[len(c.Username)+1:], pwBytes)
	encoded := base64.StdEncoding.EncodeToString(buf)
	auth.ZeroBytes(buf)
	req.Header.Set("Authorization", "Basic "+encoded)
}

// isConnectionFallbackError reports whether err is a TCP dial/connection error suitable
// for falling back from :8888/restconf/data to :443/api/data. TLS certificate errors,
// pin mismatches, HTTP auth failures, and context cancellation never trigger fallback.
func isConnectionFallbackError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, ErrTLSPinMismatch) || errors.Is(err, context.Canceled) {
		return false
	}
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var recordErr tls.RecordHeaderError
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) || errors.As(err, &recordErr) {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "actively refused") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "operation not permitted")
}

// Login authenticates to F5OS RESTCONF via Basic Auth on GET .../f5-system-version:version
// and captures the X-Auth-Token response header for subsequent requests.
// If Port was unspecified (0), automatically falls back from :8888/restconf/data to :443/api/data
// on connection errors. Caches HTTP 401/403 failures to protect against admin account lockout.
func (c *Client) Login(ctx context.Context) error {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	_, err := c.loginLocked(ctx)
	return err
}

func (c *Client) loginLocked(ctx context.Context) ([]byte, error) {
	if c.loginFailedErr != nil {
		return nil, c.loginFailedErr
	}
	if !c.hasPassword() && !c.hasClientCert() {
		return nil, errors.New("F5OS authentication requires a password or mTLS client certificate")
	}

	attempt := func(port int, basePath string) (*http.Response, error) {
		u := c.dataURLFor(port, basePath, "openconfig-system:system/f5-system-version:version")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", MediaTypeYangJSON)
		req.Header.Set("Content-Type", MediaTypeYangJSON)
		req.Header.Set("User-Agent", client.DefaultUserAgent)
		if c.hasPassword() {
			c.setBasicAuthHeader(req)
		}
		return c.HTTPClient.Do(req)
	}

	resp, err := attempt(c.Port, c.BasePath)
	if err != nil && c.autoPortFallback && c.Port == DefaultRestconfPort && isConnectionFallbackError(ctx, err) {
		respAlt, errAlt := attempt(AltPort, AltBasePath)
		if errAlt == nil {
			c.Port = AltPort
			c.BasePath = AltBasePath
			c.autoPortFallback = false
			resp = respAlt
			err = nil
		} else {
			return nil, fmt.Errorf("F5OS connection failed on :%d (%v) and fallback :%d (%w)", DefaultRestconfPort, err, AltPort, errAlt)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("F5OS RESTCONF login request failed: %w", err)
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if readErr != nil {
		return nil, fmt.Errorf("failed reading F5OS login response: %w", readErr)
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		authErr := fmt.Errorf("F5OS authentication failed on %s (HTTP %d): %s", c.Host, resp.StatusCode, summarizeRestconfError(body))
		c.loginFailedErr = authErr
		return nil, authErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("F5OS login returned unexpected HTTP %d: %s", resp.StatusCode, summarizeRestconfError(body))
	}

	if tok := strings.TrimSpace(resp.Header.Get("X-Auth-Token")); tok != "" {
		if len(c.authToken) > 0 {
			auth.ZeroBytes(c.authToken)
		}
		c.authToken = []byte(tok)
	}
	c.loginFailedErr = nil
	return body, nil
}

// ensureAuthToken ensures an X-Auth-Token has been acquired (or mTLS cert is configured)
// and returns a snapshot copy of the token string.
func (c *Client) ensureAuthToken(ctx context.Context) (string, error) {
	c.authMu.Lock()
	if len(c.authToken) > 0 {
		tok := string(c.authToken)
		c.authMu.Unlock()
		return tok, nil
	}
	if c.loginFailedErr != nil {
		err := c.loginFailedErr
		c.authMu.Unlock()
		return "", err
	}
	if !c.hasPassword() && c.hasClientCert() {
		c.authMu.Unlock()
		return "", nil
	}
	_, err := c.loginLocked(ctx)
	if err != nil {
		c.authMu.Unlock()
		return "", err
	}
	tok := string(c.authToken)
	c.authMu.Unlock()
	return tok, nil
}

// HasAuthToken reports whether the client currently holds a cached X-Auth-Token.
func (c *Client) HasAuthToken() bool {
	if c == nil {
		return false
	}
	c.authMu.Lock()
	defer c.authMu.Unlock()
	return len(c.authToken) > 0
}

// doRequest executes a RESTCONF request using X-Auth-Token authentication,
// automatically authenticating first if needed and refreshing once on HTTP 401.
func (c *Client) doRequest(ctx context.Context, method, relPath string, bodyBytes []byte, contentType, accept string, extraHeaders map[string]string) (*http.Response, error) {
	tok, err := c.ensureAuthToken(ctx)
	if err != nil {
		return nil, err
	}

	buildReq := func(token string) (*http.Request, error) {
		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, c.DataURL(relPath), bodyReader)
		if reqErr != nil {
			return nil, reqErr
		}
		if bodyBytes != nil {
			req.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(bodyBytes)), nil
			}
			req.ContentLength = int64(len(bodyBytes))
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		req.Header.Set("User-Agent", client.DefaultUserAgent)
		if token != "" {
			req.Header.Set("X-Auth-Token", token)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		return req, nil
	}

	req, err := buildReq(tok)
	if err != nil {
		return nil, err
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}

	// On HTTP 401 (expired X-Auth-Token), re-authenticate once and retry.
	if resp.StatusCode == http.StatusUnauthorized && (c.hasPassword() || c.hasClientCert()) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()

		c.authMu.Lock()
		if len(c.authToken) > 0 {
			auth.ZeroBytes(c.authToken)
			c.authToken = nil
		}
		_, reauthErr := c.loginLocked(ctx)
		newTok := string(c.authToken)
		c.authMu.Unlock()

		if reauthErr != nil {
			return nil, reauthErr
		}

		req2, err2 := buildReq(newTok)
		if err2 != nil {
			return nil, err2
		}
		return c.HTTPClient.Do(req2)
	}

	return resp, nil
}

// doYangJSON sends an authenticated application/yang-data+json request and returns status + body.
func (c *Client) doYangJSON(ctx context.Context, method, relPath string, payload any) (int, []byte, error) {
	var bodyBytes []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("failed to marshal RESTCONF payload: %w", err)
		}
		bodyBytes = b
	}
	resp, err := c.doRequest(ctx, method, relPath, bodyBytes, MediaTypeYangJSON, MediaTypeYangJSON, nil)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("failed reading RESTCONF response: %w", err)
	}
	return resp.StatusCode, respBody, nil
}

// summarizeRestconfError extracts a concise human-readable message from an ietf-restconf:errors JSON payload.
func summarizeRestconfError(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return "empty response"
	}
	var parsed struct {
		Errors struct {
			Error []struct {
				ErrorType    string `json:"error-type"`
				ErrorTag     string `json:"error-tag"`
				ErrorMessage string `json:"error-message"`
			} `json:"error"`
		} `json:"ietf-restconf:errors"`
		ErrorMessage string `json:"error-message"`
		Message      string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		if len(parsed.Errors.Error) > 0 {
			e := parsed.Errors.Error[0]
			if e.ErrorMessage != "" && e.ErrorTag != "" {
				return fmt.Sprintf("%s: %s", e.ErrorTag, e.ErrorMessage)
			}
			if e.ErrorMessage != "" {
				return e.ErrorMessage
			}
			if e.ErrorTag != "" {
				return e.ErrorTag
			}
		}
		if parsed.ErrorMessage != "" {
			return parsed.ErrorMessage
		}
		if parsed.Message != "" {
			return parsed.Message
		}
	}
	if len(trimmed) > 300 {
		return trimmed[:300] + "..."
	}
	return trimmed
}
