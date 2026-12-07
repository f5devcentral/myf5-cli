package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"

	"myf5-cli/pkg/client"
)

// The whole point of these probes is to tell an auth failure apart from a
// routing failure. 401/403 must read as credential problems and 404 must not,
// because conflating them is what made a broken endpoint look healthy.
func TestDescribeHTTPStatusSeparatesAuthFromRouting(t *testing.T) {
	tests := []struct {
		name       string
		code       int
		wantStatus string
		wantInRem  string
	}{
		{"ok", http.StatusOK, "PASS", ""},
		{"unauthorized", http.StatusUnauthorized, "FAIL", "token was rejected"},
		{"forbidden", http.StatusForbidden, "FAIL", "not entitled"},
		{"not found", http.StatusNotFound, "FAIL", "routing"},
		{"rate limited", http.StatusTooManyRequests, "WARN", "10 requests per minute"},
		{"server error", http.StatusBadGateway, "WARN", "transient"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, detail, rem := describeHTTPStatus(tc.code, "body")
			if status != tc.wantStatus {
				t.Errorf("code %d: got status %q, want %q", tc.code, status, tc.wantStatus)
			}
			if detail == "" {
				t.Error("expected a non-empty detail")
			}
			if tc.wantInRem != "" && !strings.Contains(rem, tc.wantInRem) {
				t.Errorf("code %d: remediation %q missing %q", tc.code, rem, tc.wantInRem)
			}
		})
	}

	// A 404 must not send the operator off to fix their credentials: the token
	// was accepted and the gateway simply had no route for the path.
	_, _, rem404 := describeHTTPStatus(http.StatusNotFound, "")
	lower := strings.ToLower(rem404)
	for _, blame := range []string{"token was rejected", "re-enter", "--configure", "not entitled"} {
		if strings.Contains(lower, blame) {
			t.Errorf("404 remediation must not send the user to fix credentials, got %q", rem404)
		}
	}
	if !strings.Contains(lower, "routing") {
		t.Errorf("404 remediation should name the routing cause, got %q", rem404)
	}
}

// A long error body must not be pasted wholesale into terminal output.
func TestDescribeHTTPStatusTruncatesBody(t *testing.T) {
	_, detail, _ := describeHTTPStatus(http.StatusNotFound, strings.Repeat("x", 5000))
	if len(detail) > 400 {
		t.Errorf("detail should be truncated, got %d chars", len(detail))
	}
	if !strings.Contains(detail, "...") {
		t.Error("expected truncation marker")
	}
}

func TestProbeGetJSONClassifiesResponses(t *testing.T) {
	client.ClearGlobalProxy()
	t.Setenv("NO_PROXY", "*")

	for _, tc := range []struct {
		name       string
		code       int
		wantStatus string
	}{
		{"success", http.StatusOK, "PASS"},
		{"gateway 404", http.StatusNotFound, "FAIL"},
		{"unauthorized", http.StatusUnauthorized, "FAIL"},
		{"rate limited", http.StatusTooManyRequests, "WARN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client.SetDialContext(newInMemoryPipeDialer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("doctor probes must be read-only, got %s", r.Method)
				}
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(`{"ok":false}`))
			})))
			t.Cleanup(func() { client.SetDialContext(nil) })

			got := probeGetJSON(context.Background(), "http://doctor.test", "test-token", "Probe")
			if got.Status != tc.wantStatus {
				t.Errorf("got %q, want %q (detail: %s)", got.Status, tc.wantStatus, got.Detail)
			}
		})
	}
}

// The bearer token must never be echoed into output an operator may paste
// into an issue, even when the endpoint fails.
func TestProbeGetJSONNeverLeaksToken(t *testing.T) {
	const secret = "super-secret-token-value"
	client.ClearGlobalProxy()
	t.Setenv("NO_PROXY", "*")

	client.SetDialContext(newInMemoryPipeDialer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
			t.Errorf("expected bearer token to be sent, got %q", got)
		}
		w.WriteHeader(http.StatusUnauthorized)
		// Hostile server reflecting the token back in its body.
		_, _ = w.Write([]byte(`{"error":"bad token ` + secret + `"}`))
	})))
	t.Cleanup(func() { client.SetDialContext(nil) })

	res := probeGetJSON(context.Background(), "http://doctor.test", secret, "Probe")
	if strings.Contains(res.Detail+res.Remediation, secret) {
		t.Errorf("probe output leaked the token: %s", res.Detail)
	}
}

func TestProbeGetJSONSendsCustomAccept(t *testing.T) {
	const vendor = "application/vnd.f5.ihealth.api+json"
	var seen string
	client.ClearGlobalProxy()
	t.Setenv("NO_PROXY", "*")

	client.SetDialContext(newInMemoryPipeDialer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("Accept")
		w.WriteHeader(http.StatusOK)
	})))
	t.Cleanup(func() { client.SetDialContext(nil) })

	probeGetJSON(context.Background(), "http://doctor.test", "t", "Probe", vendor)
	if seen != vendor {
		t.Errorf("expected Accept %q, got %q", vendor, seen)
	}
}

func TestProbeGetJSONHandlesUnreachableHost(t *testing.T) {
	client.ClearGlobalProxy()
	t.Setenv("NO_PROXY", "*")

	client.SetDialContext(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial tcp 127.0.0.1:443: connect: connection refused")
	})
	t.Cleanup(func() { client.SetDialContext(nil) })

	res := probeGetJSON(context.Background(), "http://unreachable.test/probe", "t", "Probe")
	if res.Status != "FAIL" {
		t.Errorf("expected FAIL for an unreachable host, got %q", res.Status)
	}
	if res.Remediation == "" {
		t.Error("expected remediation advice for a connection failure")
	}
}

// The `k` usage key travels in the query string, so a failing probe must not
// reproduce the request URL in its output.
func TestProbeGetJSONNeverLeaksQueryKey(t *testing.T) {
	const apiKey = "UKKD3Vxv7NHrM3QmYk8Fk2mZnLtljAKX"
	client.ClearGlobalProxy()
	t.Setenv("NO_PROXY", "*")

	client.SetDialContext(newInMemoryPipeDialer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"fault":"not routed"}`))
	})))
	t.Cleanup(func() { client.SetDialContext(nil) })

	res := probeGetJSON(context.Background(), "http://doctor.test/cases?k="+apiKey, "tok", "Support cases API")
	if strings.Contains(res.Detail+res.Remediation, apiKey) {
		t.Errorf("probe output leaked the API usage key: %s", res.Detail)
	}
}

// When the HTTP transport itself fails (DNS, firewall, proxy), Go's *url.Error
// embeds the full request URL including ?k=<apiKey>. probeGetJSON must scrub
// query parameters and bearer tokens before surfacing the error.
func TestProbeGetJSONNeverLeaksQueryKeyOnTransportError(t *testing.T) {
	const apiKey = "UKKD3Vxv7NHrM3QmYk8Fk2mZnLtljAKX"
	const bearerToken = "super-secret-bearer-token-xyz"
	client.ClearGlobalProxy()
	t.Setenv("NO_PROXY", "*")

	client.SetDialContext(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial tcp 192.0.2.1:443: connect: connection refused")
	})
	t.Cleanup(func() { client.SetDialContext(nil) })

	res := probeGetJSON(
		context.Background(),
		"http://support.test/case-management/v1/cases/metadata?k="+apiKey,
		bearerToken,
		"Support cases API",
	)
	if res.Status != "FAIL" {
		t.Errorf("expected FAIL on transport error, got %q", res.Status)
	}
	if res.Remediation == "" {
		t.Error("expected non-empty remediation on transport error")
	}
	combined := res.Detail + "\n" + res.Remediation
	if strings.Contains(combined, apiKey) {
		t.Errorf("probe output leaked the API usage key on transport error: %s", res.Detail)
	}
	if strings.Contains(combined, "?k=") {
		t.Errorf("probe output leaked query parameter on transport error: %s", res.Detail)
	}
	if strings.Contains(combined, bearerToken) {
		t.Errorf("probe output leaked bearer token on transport error: %s", res.Detail)
	}
	if !strings.Contains(res.Detail, "/case-management/v1/cases/metadata") {
		t.Errorf("expected scrubbed detail to preserve endpoint path, got %q", res.Detail)
	}
	if !strings.Contains(res.Detail, "connection refused") {
		t.Errorf("expected scrubbed detail to preserve underlying transport cause, got %q", res.Detail)
	}
}

// Operators must get a diagnosis, not a JSON dump. Every supported payload
// shape should be translated, and no output should retain raw envelope syntax.
func TestExplainBodyTranslatesPayloads(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantHas  string
		wantNoJS bool
	}{
		{
			name:     "apigee routing fault",
			body:     `{"fault":{"faultstring":"Unable to identify proxy for host: support and url: /downloads-management/v1/downloads/metadata","detail":{"errorcode":"messaging.adaptors.http.flow.ApplicationNotFound"}}}`,
			wantHas:  "no route registered",
			wantNoJS: true,
		},
		{
			name:     "simple message",
			body:     `{"message":"Invalid access token"}`,
			wantHas:  "Invalid access token",
			wantNoJS: true,
		},
		{
			name:     "oauth error description",
			body:     `{"error":"invalid_client","error_description":"Client authentication failed"}`,
			wantHas:  "Client authentication failed",
			wantNoJS: true,
		},
		{
			name:     "rate limit array",
			body:     `[{"code":"rate-limit","message":"Request rate exceeded 10pm"}]`,
			wantHas:  "Request rate exceeded",
			wantNoJS: true,
		},
		{
			name:     "html error page",
			body:     `<html><head><title>502 Bad Gateway</title></head><body>nginx</body></html>`,
			wantHas:  "502 Bad Gateway",
			wantNoJS: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := explainBody(tc.body)
			if !strings.Contains(got, tc.wantHas) {
				t.Errorf("explainBody(%s) = %q, want it to contain %q", tc.name, got, tc.wantHas)
			}
			if tc.wantNoJS {
				for _, raw := range []string{`{"`, `"}`, `faultstring`, `<html`} {
					if strings.Contains(got, raw) {
						t.Errorf("explained output still contains raw payload syntax %q: %s", raw, got)
					}
				}
			}
		})
	}
}

func TestExplainBodyHandlesEmptyAndUnknown(t *testing.T) {
	if got := explainBody("   "); got != "" {
		t.Errorf("empty body should explain to empty string, got %q", got)
	}
	long := strings.Repeat("unstructured text ", 100)
	got := explainBody(long)
	if len(got) > 200 {
		t.Errorf("unknown payload should be truncated, got %d chars", len(got))
	}
}

// --explain must cover every scenario without making network calls, and each
// entry must render a status and actionable text.
func TestDoctorScenariosAreWellFormed(t *testing.T) {
	scenarios := doctorScenarios()
	if len(scenarios) < 8 {
		t.Fatalf("expected the scenario catalogue to be reasonably complete, got %d", len(scenarios))
	}

	seen := map[string]bool{}
	for _, sc := range scenarios {
		if sc.Name == "" {
			t.Error("scenario missing a name")
		}
		if seen[sc.Name] {
			t.Errorf("duplicate scenario name %q", sc.Name)
		}
		seen[sc.Name] = true

		var res probeResult
		if sc.Fixed != nil {
			res = *sc.Fixed
		} else {
			status, detail, rem := describeHTTPStatus(sc.Code, sc.Body)
			res = probeResult{Status: status, Detail: detail, Remediation: rem}
		}
		if res.Status == "" || res.Detail == "" {
			t.Errorf("scenario %q rendered an empty status or detail", sc.Name)
		}
		if res.Status == "FAIL" && res.Remediation == "" {
			t.Errorf("scenario %q is a FAIL but offers no remediation", sc.Name)
		}
	}
}

func TestProbeTokenSkipsWhenNoCredentials(t *testing.T) {
	tok, res := probeToken(context.Background(), "", nil, "myf5_scope", "MyF5")
	if tok != "" {
		t.Error("expected no token")
	}
	if res.Status != "INFO" {
		t.Errorf("missing credentials should be INFO, not %q", res.Status)
	}
	if res.failed() {
		t.Error("absent optional credentials must not fail the audit")
	}
}
