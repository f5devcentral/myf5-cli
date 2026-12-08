package main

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

	"myf5-cli/pkg/auth"
	"myf5-cli/pkg/cases"
	"myf5-cli/pkg/client"
	"myf5-cli/pkg/downloads"
	"myf5-cli/pkg/ihealth"
)

// probeResult is the outcome of a single read-only diagnostic probe.
type probeResult struct {
	Status string // "PASS", "FAIL", "WARN" or "INFO"
	Detail string
	// Remediation is operator-facing advice shown when the probe did not pass.
	Remediation string
}

func (r probeResult) failed() bool { return r.Status == "FAIL" }

// apigeeFault models the error envelope F5's API gateway returns. Operators
// should never have to read this structure themselves.
type apigeeFault struct {
	Fault struct {
		FaultString string `json:"faultstring"`
		Detail      struct {
			ErrorCode string `json:"errorcode"`
		} `json:"detail"`
	} `json:"fault"`
}

// explainBody converts an API error payload into a sentence an operator can act
// on, falling back to a trimmed excerpt when the shape is unrecognised.
//
// Operators get a diagnosis, not a JSON dump: raw payloads like
// {"fault":{"faultstring":"Unable to identify proxy for host: support ..."}}
// describe the gateway's internal routing vocabulary, not the user's problem.
func explainBody(body string) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return ""
	}

	var fault apigeeFault
	if err := json.Unmarshal([]byte(trimmed), &fault); err == nil && fault.Fault.FaultString != "" {
		msg := fault.Fault.FaultString
		code := fault.Fault.Detail.ErrorCode

		// "Unable to identify proxy for host" means the gateway has no API proxy
		// bound to that host+path pair: the request never reached a service.
		if strings.Contains(msg, "Unable to identify proxy for host") ||
			strings.Contains(code, "ApplicationNotFound") {
			return "the API gateway has no route registered for this host and path, so the request never reached the service (the endpoint path or host is wrong, not your credentials)"
		}
		if strings.Contains(strings.ToLower(msg), "rate limit") ||
			strings.Contains(strings.ToLower(code), "quota") {
			return "the API gateway rejected the request for exceeding its rate limit"
		}
		if strings.Contains(strings.ToLower(msg), "invalid api key") ||
			strings.Contains(strings.ToLower(code), "invalidapikey") {
			return "the API gateway rejected the 'k' usage key"
		}
		return fmt.Sprintf("the API gateway reported: %s", msg)
	}

	// {"message": "..."} / {"error_description": "..."} style payloads.
	var simple struct {
		Message          string `json:"message"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal([]byte(trimmed), &simple); err == nil {
		for _, m := range []string{simple.ErrorDescription, simple.Message, simple.Error} {
			if strings.TrimSpace(m) != "" {
				return strings.TrimSpace(m)
			}
		}
	}

	// MyF5 rate-limit responses arrive as a JSON array of coded messages.
	var coded []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(trimmed), &coded); err == nil && len(coded) > 0 {
		for _, c := range coded {
			if strings.TrimSpace(c.Message) != "" {
				return strings.TrimSpace(c.Message)
			}
		}
	}

	// HTML error pages: surface the title rather than the markup.
	if strings.HasPrefix(strings.ToLower(trimmed), "<") {
		if t := htmlTitleOf(trimmed); t != "" {
			return fmt.Sprintf("the server returned an HTML error page titled %q", t)
		}
		return "the server returned an HTML error page instead of JSON, which usually means a proxy or captive portal intercepted the request"
	}

	// Not a recognised envelope: show a short excerpt rather than a wall of text.
	collapsed := strings.Join(strings.Fields(trimmed), " ")
	if len(collapsed) > 160 {
		collapsed = collapsed[:160] + "..."
	}
	return collapsed
}

// htmlTitleOf extracts the <title> text from an HTML error page, if present.
func htmlTitleOf(s string) string {
	lower := strings.ToLower(s)
	start := strings.Index(lower, "<title")
	if start < 0 {
		return ""
	}
	open := strings.Index(lower[start:], ">")
	if open < 0 {
		return ""
	}
	start += open + 1
	end := strings.Index(lower[start:], "</title>")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(strings.Join(strings.Fields(s[start:start+end]), " "))
}

// describeHTTPStatus turns an API status code into a specific diagnosis.
//
// The distinction that matters here is auth versus routing: a 401/403 means the
// token was rejected, while a 404 means the token was fine and the gateway did
// not route the path. Collapsing the two is what let a broken endpoint look
// healthy in earlier versions of this command.
func describeHTTPStatus(code int, body string) (status, detail, remediation string) {
	explained := explainBody(body)
	withBody := func(headline string) string {
		if explained == "" {
			return headline
		}
		return headline + " - " + explained
	}

	switch {
	case code == http.StatusOK:
		return "PASS", "HTTP 200 OK", ""
	case code == http.StatusUnauthorized:
		return "FAIL", withBody("HTTP 401 Unauthorized"),
			"The access token was rejected. Re-run 'myf5 doctor --configure' to re-enter credentials, and confirm the client is granted the audience/scope for this API."
	case code == http.StatusForbidden:
		return "FAIL", withBody("HTTP 403 Forbidden"),
			"Authenticated but not entitled. Confirm the F5 account owns this product/service, and that iHealth uses its dedicated credential pair (K000130498)."
	case code == http.StatusNotFound:
		return "FAIL", withBody("HTTP 404 Not Found"),
			"The host answered but did not route this path, so this is a gateway routing or API path problem rather than an authentication problem. Your credentials are likely fine; please report this with 'myf5 version' at https://github.com/f5devcentral/myf5-cli/issues."
	case code == http.StatusTooManyRequests:
		return "WARN", withBody("HTTP 429 Rate Limited"),
			"MyF5 APIs allow roughly 10 requests per minute. Wait 60 seconds and re-run."
	case code >= 500:
		return "WARN", withBody(fmt.Sprintf("HTTP %d upstream error", code)),
			"The API returned a server-side error. This is usually transient; retry shortly."
	default:
		return "FAIL", withBody(fmt.Sprintf("HTTP %d", code)), ""
	}
}

// probeToken attempts a real OAuth2 client-credentials exchange.
//
// It returns the token so later probes can reuse it. The token is never printed.
func probeToken(ctx context.Context, clientID string, secret []byte, scope, label string) (string, probeResult) {
	if clientID == "" || len(secret) == 0 {
		return "", probeResult{Status: "INFO", Detail: fmt.Sprintf("%s: no credentials configured; skipped", label)}
	}

	tokCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	token, err := auth.AuthenticateWithSecretBytes(tokCtx, nil, "", "", clientID, secret, scope)
	if err != nil {
		msg := err.Error()
		rem := "Verify the client ID and secret, and that this client is granted the requested audience."
		switch {
		case strings.Contains(msg, "401") || strings.Contains(strings.ToLower(msg), "invalid_client"):
			rem = "The identity provider rejected these credentials. Re-run 'myf5 doctor --configure' to re-enter them."
		case strings.Contains(msg, "403") || strings.Contains(strings.ToLower(msg), "not authorized to access resource server"):
			rem = "This client is not granted the requested audience. iHealth requires a dedicated credential pair (K000130498)."
		case strings.Contains(strings.ToLower(msg), "timeout") || strings.Contains(strings.ToLower(msg), "deadline"):
			rem = "The token request timed out. Check egress to the identity provider and any proxy configuration."
		}
		return "", probeResult{Status: "FAIL", Detail: fmt.Sprintf("%s: %v", label, err), Remediation: rem}
	}

	return token, probeResult{Status: "PASS", Detail: fmt.Sprintf("%s: token acquired (expires per IdP policy)", label)}
}

var queryKeyParamRe = regexp.MustCompile(`([?&])k=[^&\s"']+`)

// scrubProbeError strips URL query parameters (such as the `k` API usage key)
// and bearer tokens from transport or URL errors before formatting them into
// operator-visible diagnostics.
func scrubProbeError(err error, rawURL, token string) string {
	if err == nil {
		return ""
	}

	sanitized := err
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		sanitized = &url.Error{
			Op:  urlErr.Op,
			URL: sanitizeURLForError(urlErr.URL),
			Err: urlErr.Err,
		}
	}

	msg := sanitized.Error()
	if parsed, pErr := url.Parse(rawURL); pErr == nil && parsed.RawQuery != "" {
		msg = strings.ReplaceAll(msg, "?"+parsed.RawQuery, "")
	} else if idx := strings.IndexByte(rawURL, '?'); idx >= 0 {
		msg = strings.ReplaceAll(msg, rawURL[idx:], "")
	}
	msg = queryKeyParamRe.ReplaceAllString(msg, "${1}k=[REDACTED]")
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[REDACTED]")
	}
	return msg
}

func sanitizeURLForError(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		if idx := strings.IndexByte(raw, '?'); idx >= 0 {
			return raw[:idx]
		}
		return raw
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.User = nil
	return u.String()
}

// probeGetJSON issues one authenticated read-only GET and classifies the result.
//
// The request is always a GET and is only ever sent to the F5 API hosts listed
// by the caller, so running doctor can never change server-side state.
func probeGetJSON(ctx context.Context, rawURL, token, label string, accept ...string) probeResult {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return probeResult{Status: "FAIL", Detail: fmt.Sprintf("%s: %s", label, scrubProbeError(err, rawURL, token))}
	}
	acceptHeader := "application/json"
	if len(accept) > 0 && accept[0] != "" {
		acceptHeader = accept[0]
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", acceptHeader)
	req.Header.Set("User-Agent", client.DefaultUserAgent+" (doctor)")

	httpClient := client.NewSecureHTTPClient(25 * time.Second)
	resp, err := httpClient.Do(req)
	if err != nil {
		return probeResult{
			Status:      "FAIL",
			Detail:      fmt.Sprintf("%s: %s", label, scrubProbeError(err, rawURL, token)),
			Remediation: "The request did not complete. Check egress, DNS and proxy settings for this host.",
		}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	// An error body is echoed to the operator, so scrub any occurrence of the
	// bearer token first: an upstream that reflects the credential back would
	// otherwise have doctor print it to a terminal or an issue report.
	safeBody := string(body)
	if token != "" {
		safeBody = strings.ReplaceAll(safeBody, token, "[REDACTED]")
	}

	status, detail, rem := describeHTTPStatus(resp.StatusCode, safeBody)
	return probeResult{Status: status, Detail: fmt.Sprintf("%s: %s", label, detail), Remediation: rem}
}

// doctorScenario is one diagnostic outcome doctor can report, used by --explain
// to show operators what each failure looks like before they encounter it.
type doctorScenario struct {
	Name string
	// Code is the HTTP status that produces this outcome, or 0 for scenarios
	// that do not originate from an API response.
	Code int
	Body string
	// Fixed is used for non-HTTP scenarios that are reported directly.
	Fixed *probeResult
}

// doctorScenarios enumerates every diagnosis doctor can produce. Keeping these
// in one place means --explain cannot silently drift from real behaviour: each
// entry is rendered through the same describeHTTPStatus the live probes use.
func doctorScenarios() []doctorScenario {
	return []doctorScenario{
		{
			Name: "Everything healthy",
			Code: 200,
		},
		{
			Name: "Gateway cannot route the path (the 'downloads browse' 404)",
			Code: 404,
			Body: `{"fault":{"faultstring":"Unable to identify proxy for host: support and url: /downloads-management/v1/downloads/metadata","detail":{"errorcode":"messaging.adaptors.http.flow.ApplicationNotFound"}}}`,
		},
		{
			Name: "Token rejected by the API",
			Code: 401,
			Body: `{"message":"Invalid access token"}`,
		},
		{
			Name: "Authenticated but not entitled",
			Code: 403,
			Body: `{"message":"not authorized to access resource server"}`,
		},
		{
			Name: "Rate limited",
			Code: 429,
			Body: `[{"code":"rate-limit","message":"Request rate exceeded 10pm"}]`,
		},
		{
			Name: "Upstream server error",
			Code: 502,
			Body: `<html><title>502 Bad Gateway</title></html>`,
		},
		{
			Name: "Credentials missing entirely",
			Fixed: &probeResult{
				Status:      "FAIL",
				Detail:      "MyF5 credentials unavailable: no credentials found for profile \"default\"",
				Remediation: "Run 'myf5 doctor --configure' to store credentials.",
			},
		},
		{
			Name: "Bad client ID or secret (token request rejected)",
			Fixed: &probeResult{
				Status:      "FAIL",
				Detail:      "MyF5 (downloads, cases): token request failed with status 401: invalid_client",
				Remediation: "The identity provider rejected these credentials. Re-run 'myf5 doctor --configure' to re-enter them.",
			},
		},
		{
			Name: "Client not granted the iHealth audience (K000130498)",
			Fixed: &probeResult{
				Status:      "FAIL",
				Detail:      "iHealth: token request failed with status 403: client is not authorized to access resource server",
				Remediation: "This client is not granted the requested audience. iHealth requires a dedicated credential pair (K000130498).",
			},
		},
		{
			Name: "No dedicated iHealth credentials configured (informational)",
			Fixed: &probeResult{
				Status: "INFO",
				Detail: "iHealth: no dedicated credentials configured (K000130498)",
			},
		},
		{
			Name: "Host unreachable (proxy, DNS or firewall)",
			Fixed: &probeResult{
				Status:      "FAIL",
				Detail:      "Downloads catalog: dial tcp: lookup api.software.downloads.f5.com: no such host",
				Remediation: "The request did not complete. Check egress, DNS and proxy settings for this host.",
			},
		},
	}
}

// explainDoctorScenarios prints every diagnosis doctor can emit, without
// contacting any network service.
func explainDoctorScenarios() {
	fmt.Println("=== myf5 Doctor Diagnostic Reference ===")
	fmt.Println("\nEvery scenario doctor can report, with its exact message and remediation.")
	fmt.Println("No network requests are made by --explain.")

	for _, sc := range doctorScenarios() {
		var res probeResult
		if sc.Fixed != nil {
			res = *sc.Fixed
		} else {
			status, detail, rem := describeHTTPStatus(sc.Code, sc.Body)
			res = probeResult{Status: status, Detail: "Example endpoint: " + detail, Remediation: rem}
		}

		fmt.Printf("\n--- %s ---\n", sc.Name)
		fmt.Printf("   [%s] %s\n", res.Status, res.Detail)
		if res.Remediation != "" && res.Status != "PASS" {
			fmt.Printf("          -> %s\n", res.Remediation)
		}
	}

	fmt.Println("\nExit status: 1 if any check reports [FAIL], otherwise 0.")
	fmt.Println("[WARN] and [INFO] do not fail the audit.")
}

// runAPIDiagnostics performs the authenticated, end-to-end portion of the audit.
//
// Every probe is a read-only GET or a token request. Tokens and API keys are
// never printed. It reports whether any probe failed.
func runAPIDiagnostics(ctx context.Context, profile string) bool {
	hasError := false

	report := func(r probeResult) {
		if r.Status == "" {
			return
		}
		fmt.Printf("   [%s] %s\n", r.Status, r.Detail)
		if r.Remediation != "" && r.Status != "PASS" {
			fmt.Printf("          -> %s\n", r.Remediation)
		}
		if r.failed() {
			hasError = true
		}
	}

	// 4. Authentication
	fmt.Println("\n4. API Authentication (OAuth2 client credentials):")

	creds, err := auth.ResolveCredentials(profile)
	var myf5Token string
	if err != nil {
		report(probeResult{
			Status:      "FAIL",
			Detail:      fmt.Sprintf("MyF5 credentials unavailable: %v", err),
			Remediation: "Run 'myf5 doctor --configure' to store credentials.",
		})
	} else {
		defer creds.Zero()
		var res probeResult
		myf5Token, res = probeToken(ctx, creds.ClientID, creds.SecretBytes, auth.DefaultScope, "MyF5 (downloads, cases)")
		report(res)
	}

	// iHealth is a separate OAuth client with its own audience (K000130498), so
	// it is proved independently: MyF5 credentials working says nothing about it.
	var ihealthToken string
	if ihCreds, ihErr := auth.ResolveCredentialsForService(profile, "ihealth"); ihErr == nil {
		defer ihCreds.Zero()
		var res probeResult
		ihealthToken, res = probeToken(ctx, ihCreds.ClientID, ihCreds.SecretBytes, "ihealth", "iHealth")
		report(res)
	} else {
		report(probeResult{Status: "INFO", Detail: "iHealth: no dedicated credentials configured (K000130498)"})
	}

	// 5. Live endpoint reachability
	fmt.Println("\n5. API Endpoint Diagnostics (authenticated read-only GET):")

	if myf5Token == "" {
		report(probeResult{
			Status:      "WARN",
			Detail:      "Skipped MyF5 endpoint probes: no access token",
			Remediation: "Resolve the authentication failure above, then re-run.",
		})
	} else {
		// This is the exact request 'myf5 downloads browse' makes first. Probing
		// it directly means a gateway routing failure shows up here rather than
		// only when a user runs browse.
		primaryURL := fmt.Sprintf("https://%s%s/metadata", downloads.DefaultDownloadsFQDN, downloads.DownloadsPrefix)
		primary := probeGetJSON(ctx, primaryURL, myf5Token, fmt.Sprintf("Downloads catalog (%s)", downloads.DefaultDownloadsFQDN))
		report(primary)

		// The downloads client silently falls back to the legacy host, which can
		// mask which host actually served a request. Probe it explicitly so the
		// operator sees the state of both.
		if primary.failed() {
			legacyURL := fmt.Sprintf("https://%s%s/metadata", downloads.LegacySupportFQDN, downloads.DownloadsPrefix)
			legacy := probeGetJSON(ctx, legacyURL, myf5Token, fmt.Sprintf("Downloads catalog fallback (%s)", downloads.LegacySupportFQDN))
			// A fallback failure is already implied by the primary failure; report
			// it for diagnosis without double-counting it as a separate error.
			if legacy.failed() {
				legacy.Status = "INFO"
			}
			report(legacy)
		}

		// Support cases carry the `k` usage key as a query parameter, exactly as
		// pkg/cases does. The key is a rate-limit identifier, not a secret, but
		// it is still kept out of the printed label.
		kParam := cases.DefaultKParam
		if creds != nil && creds.APIKey != "" {
			kParam = creds.APIKey
		}
		casesURL := fmt.Sprintf("https://%s/case-management/v1/cases/metadata?k=%s", cases.DefaultSupportFQDN, kParam)
		report(probeGetJSON(ctx, casesURL, myf5Token, fmt.Sprintf("Support cases API (%s)", cases.DefaultSupportFQDN)))
	}

	if ihealthToken != "" {
		// iHealth negotiates JSON via a vendor media type rather than a URL
		// version segment (K000130498); a plain application/json Accept yields XML.
		ihURL := fmt.Sprintf("https://%s%s", ihealth.PrimaryIHealthFQDN, ihealth.QKViewsPath)
		report(probeGetJSON(ctx, ihURL, ihealthToken,
			fmt.Sprintf("iHealth QKView API (%s)", ihealth.PrimaryIHealthFQDN), ihealth.IHealthAccept))
	}

	return hasError
}
