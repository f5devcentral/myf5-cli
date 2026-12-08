package downloads

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"myf5-cli/pkg/client"
)

const (
	// DefaultDownloadsFQDN is the primary F5 Software Downloads API gateway hostname.
	// Requests against this host authenticate via OAuth2 Bearer token without a `k` query parameter.
	DefaultDownloadsFQDN = "api.software.downloads.f5.com"

	// LegacySupportFQDN is the fallback API gateway hostname tried when the primary
	// host returns HTTP 403 or fails at the transport layer and AutoFallback is enabled.
	LegacySupportFQDN = "support.apis.f5.com"

	// LegacyKParam is the default `k` API usage key sent on the legacy fallback path.
	// This public rate-limit identifier is defined in F5's OpenAPI specification and
	// can be overridden via F5_API_KEY or `api_key` in ~/.f5api_credentials.
	LegacyKParam = "UKKD3Vxv7NHrM3QmYk8Fk2mZnLtljAKX"

	maxErrorBodyExcerptBytes = 512
)

var queryKeyParamPattern = regexp.MustCompile(`(?i)([?&](?:k|key|api_key|apikey|token|access_token|secret)=)[^&\s"'<>]+`)

// Client handles interaction with the MyF5 Software Downloads API.
type Client struct {
	HTTPClient   *http.Client
	BaseFQDN     string
	Token        string
	AutoFallback bool

	// APIKey is the `k` usage key sent only on the legacy support.apis.f5.com
	// fallback path. Empty falls back to LegacyKParam.
	APIKey string
}

// String implements fmt.Stringer to ensure bearer tokens are never leaked in logs.
func (c *Client) String() string {
	if c == nil {
		return "<nil>"
	}
	tok := "[REDACTED]"
	if c.Token == "" {
		tok = "[EMPTY]"
	}
	return fmt.Sprintf("downloads.Client{BaseFQDN: %q, Token: %s, AutoFallback: %v}", c.BaseFQDN, tok, c.AutoFallback)
}

// GoString implements fmt.GoStringer.
func (c *Client) GoString() string {
	return c.String()
}

// Zero clears bearer tokens and API keys from memory.
func (c *Client) Zero() {
	if c == nil {
		return
	}
	c.Token = ""
	c.APIKey = ""
}

// NewClient initializes a MyF5 Downloads API client without an explicit API
// usage key. The key matters only on the legacy fallback path; prefer
// NewClientWithKey.
func NewClient(token string, baseFQDN string) *Client {
	return NewClientWithKey(token, baseFQDN, "")
}

// NewClientWithKey initializes a client carrying the caller's own `k` API
// usage key for the legacy fallback. An empty apiKey falls back to
// LegacyKParam.
func NewClientWithKey(token, baseFQDN, apiKey string) *Client {
	if baseFQDN == "" {
		baseFQDN = DefaultDownloadsFQDN
	}
	return &Client{
		HTTPClient:   client.NewSecureHTTPClient(30 * time.Second),
		BaseFQDN:     baseFQDN,
		Token:        token,
		AutoFallback: true,
		APIKey:       apiKey,
	}
}

// DownloadsPrefix is the gateway path prefix for all Software Downloads API endpoints.
// The leading /v1 is the API gateway route version and the inner /v1 is the service version.
const DownloadsPrefix = "/v1/downloads-management/v1/downloads"

// GetMetadata fetches the complete product hierarchy and catalog index.
func (c *Client) GetMetadata(ctx context.Context) (*DownloadsMetadataResponse, error) {
	path := DownloadsPrefix + "/metadata"
	bodyBytes, err := c.doGetWithFallback(ctx, path)
	if err != nil {
		return nil, err
	}

	var resp DownloadsMetadataResponse
	if err := json.Unmarshal(bodyBytes, &resp); err != nil {
		return nil, fmt.Errorf("failed to decode metadata response: %w", err)
	}
	return &resp, nil
}

// GetProductVersions retrieves versions, containers, and file lists for a product line.
func (c *Client) GetProductVersions(ctx context.Context, family, line string) (*ProductVersionsResponse, error) {
	path := fmt.Sprintf(
		DownloadsPrefix+"/product/%s/%s",
		url.PathEscape(family),
		url.PathEscape(line),
	)
	bodyBytes, err := c.doGetWithFallback(ctx, path)
	if err != nil {
		return nil, err
	}

	var resp ProductVersionsResponse
	if err := json.Unmarshal(bodyBytes, &resp); err != nil {
		return nil, fmt.Errorf("failed to decode product versions response: %w", err)
	}
	return &resp, nil
}

// GetFileLinks fetches signed regional CDN download links for a specific file.
func (c *Client) GetFileLinks(ctx context.Context, family, line, version, container, fileName, language string) (*FileLinksResponse, error) {
	if language == "" {
		language = "english"
	}

	path := fmt.Sprintf(
		DownloadsPrefix+"/product/%s/%s/%s/%s/%s/%s",
		url.PathEscape(family),
		url.PathEscape(line),
		url.PathEscape(version),
		url.PathEscape(language),
		url.PathEscape(container),
		url.PathEscape(fileName),
	)
	bodyBytes, err := c.doGetWithFallback(ctx, path)
	if err != nil {
		// If cold 403, ESDP API gateway often requires an active product line session
		// before issuing signed download links. Warm the session and retry once.
		if strings.Contains(err.Error(), "403") {
			_, _ = c.GetProductVersions(ctx, family, line)
			bodyBytes, err = c.doGetWithFallback(ctx, path)
		}
		if err != nil {
			return nil, err
		}
	}

	var resp FileLinksResponse
	if err := json.Unmarshal(bodyBytes, &resp); err != nil {
		return nil, fmt.Errorf("failed to decode file links response: %w", err)
	}
	return &resp, nil
}

type sanitizedError struct {
	msg       string
	raw       error
	secondary error
}

func (e *sanitizedError) Error() string {
	return e.msg
}

func (e *sanitizedError) Is(target error) bool {
	return errors.Is(e.raw, target) || (e.secondary != nil && errors.Is(e.secondary, target))
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return client.NewSecureHTTPClient(30 * time.Second)
}

func redactQueryValues(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			parts[i] = part[:eq+1] + "[REDACTED]"
		}
	}
	return strings.Join(parts, "&")
}

func (c *Client) sanitizeText(s string) string {
	if s == "" {
		return ""
	}
	s = queryKeyParamPattern.ReplaceAllString(s, "${1}[REDACTED]")
	if c != nil {
		if c.Token != "" {
			s = strings.ReplaceAll(s, c.Token, "[REDACTED]")
		}
		if c.APIKey != "" {
			s = strings.ReplaceAll(s, c.APIKey, "[REDACTED]")
			if escaped := url.QueryEscape(c.APIKey); escaped != c.APIKey {
				s = strings.ReplaceAll(s, escaped, "[REDACTED]")
			}
		}
	}
	if LegacyKParam != "" {
		s = strings.ReplaceAll(s, LegacyKParam, "[REDACTED]")
	}
	return s
}

func (c *Client) redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return c.sanitizeText(raw)
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "[REDACTED]")
		}
	}
	if u.RawQuery != "" {
		u.RawQuery = redactQueryValues(u.RawQuery)
	}
	return c.sanitizeText(u.String())
}

func (c *Client) sanitizeBodyExcerpt(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	s := strings.TrimSpace(c.sanitizeText(string(body)))
	if s == "" {
		return ""
	}
	if len(s) <= maxErrorBodyExcerptBytes {
		return s
	}
	cut := maxErrorBodyExcerptBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func (c *Client) sanitizeError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil && urlErr.URL != "" {
		msg = strings.ReplaceAll(msg, urlErr.URL, c.redactURL(urlErr.URL))
	}
	msg = c.sanitizeText(msg)
	return &sanitizedError{msg: msg, raw: err}
}

// doGetWithFallback executes a GET request against BaseFQDN without 'k'.
// If BaseFQDN returns 403 or encounters a transport failure (with AutoFallback
// enabled), it falls back to support.apis.f5.com with 'k'.
//
// HTTP 404 from the primary host is treated as terminal and is never masked by
// fallback, because 404 indicates an unrouted path or missing resource rather
// than an entitlement gap (and support.apis.f5.com returns Apigee
// ApplicationNotFound for /downloads-management/v1/downloads paths). When
// fallback is attempted and also fails, the returned error includes both the
// primary failure and the sanitized fallback failure.
func (c *Client) doGetWithFallback(ctx context.Context, path string) ([]byte, error) {
	scheme := "https"
	fqdn := c.BaseFQDN
	if fqdn == "" {
		fqdn = DefaultDownloadsFQDN
	}
	if strings.HasPrefix(fqdn, "http://") {
		scheme = "http"
		fqdn = strings.TrimPrefix(fqdn, "http://")
	} else if strings.HasPrefix(fqdn, "https://") {
		fqdn = strings.TrimPrefix(fqdn, "https://")
	}

	primaryURL := fmt.Sprintf("%s://%s%s", scheme, fqdn, path)
	safePrimaryURL := c.redactURL(primaryURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, primaryURL, nil)
	if err != nil {
		return nil, c.sanitizeError(fmt.Errorf("failed to create request for %s (%s): %w", fqdn, safePrimaryURL, err))
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", client.DefaultUserAgent)

	httpClient := c.httpClient()
	var primaryErr error
	var canFallback bool

	resp, err := httpClient.Do(req)
	if err != nil {
		safeErr := c.sanitizeError(err)
		primaryErr = &sanitizedError{
			msg: fmt.Sprintf("primary host %s (%s) transport error: %v", fqdn, safePrimaryURL, safeErr),
			raw: err,
		}
		canFallback = c.AutoFallback &&
			!strings.Contains(fqdn, LegacySupportFQDN) &&
			ctx.Err() == nil &&
			!errors.Is(err, context.Canceled) &&
			!errors.Is(err, context.DeadlineExceeded)
	} else {
		// Bound JSON catalog API responses to 10 MB maximum to guard runtime heap
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
		resp.Body.Close()

		if readErr == nil && resp.StatusCode == http.StatusOK {
			return body, nil
		}

		if readErr != nil {
			safeReadErr := c.sanitizeError(readErr)
			primaryErr = &sanitizedError{
				msg: fmt.Sprintf("primary host %s (%s) returned HTTP %d but reading response failed: %v", fqdn, safePrimaryURL, resp.StatusCode, safeReadErr),
				raw: readErr,
			}
			canFallback = c.AutoFallback &&
				!strings.Contains(fqdn, LegacySupportFQDN) &&
				ctx.Err() == nil &&
				!errors.Is(readErr, context.Canceled) &&
				!errors.Is(readErr, context.DeadlineExceeded)
		} else {
			excerpt := c.sanitizeBodyExcerpt(body)
			if excerpt != "" {
				primaryErr = fmt.Errorf("primary host %s (%s) returned HTTP %d: %s", fqdn, safePrimaryURL, resp.StatusCode, excerpt)
			} else {
				primaryErr = fmt.Errorf("primary host %s (%s) returned HTTP %d", fqdn, safePrimaryURL, resp.StatusCode)
			}
			canFallback = c.AutoFallback &&
				resp.StatusCode == http.StatusForbidden &&
				!strings.Contains(fqdn, LegacySupportFQDN)
		}
	}

	if !canFallback {
		return nil, primaryErr
	}

	fbBody, fbErr := c.doLegacyFallback(ctx, path)
	if fbErr == nil {
		return fbBody, nil
	}
	return nil, &sanitizedError{
		msg:       fmt.Sprintf("%v; %v", primaryErr, fbErr),
		raw:       primaryErr,
		secondary: fbErr,
	}
}

func (c *Client) doLegacyFallback(ctx context.Context, path string) ([]byte, error) {
	apiKey := c.APIKey
	if apiKey == "" {
		apiKey = LegacyKParam
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	fallbackURL := fmt.Sprintf("https://%s%s%sk=%s", LegacySupportFQDN, path, sep, apiKey)
	redactedURL := c.redactURL(fmt.Sprintf("https://%s%s%sk=[REDACTED]", LegacySupportFQDN, path, sep))

	httpClient := c.httpClient()

	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fallbackURL, nil)
		if err != nil {
			return nil, &sanitizedError{
				msg: fmt.Sprintf("failed to create fallback request for %s: %v", redactedURL, c.sanitizeError(err)),
				raw: err,
			}
		}
		req.Header.Set("Authorization", "Bearer "+c.Token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", client.DefaultUserAgent+" (Legacy Fallback)")

		resp, err := httpClient.Do(req)
		if err != nil {
			safeErr := c.sanitizeError(err)
			return nil, &sanitizedError{
				msg: fmt.Sprintf("fallback request to %s failed: %v", redactedURL, safeErr),
				raw: err,
			}
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
		resp.Body.Close()
		if readErr != nil {
			safeReadErr := c.sanitizeError(readErr)
			return nil, &sanitizedError{
				msg: fmt.Sprintf("failed to read fallback response from %s: %v", redactedURL, safeReadErr),
				raw: readErr,
			}
		}

		if resp.StatusCode == http.StatusOK {
			return body, nil
		}

		if resp.StatusCode == http.StatusTooManyRequests && attempt < 2 {
			backoff := time.Duration(attempt+2) * time.Second
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
			continue
		}

		excerpt := c.sanitizeBodyExcerpt(body)
		if excerpt != "" {
			return nil, fmt.Errorf("fallback to %s failed with status %d: %s", redactedURL, resp.StatusCode, excerpt)
		}
		return nil, fmt.Errorf("fallback to %s failed with status %d", redactedURL, resp.StatusCode)
	}

	return nil, fmt.Errorf("fallback request to %s failed after rate limit retries", redactedURL)
}
