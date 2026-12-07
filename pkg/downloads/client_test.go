package downloads

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type mockServer struct {
	URL    string
	client *http.Client
}

func (m *mockServer) Close()               {}
func (m *mockServer) Client() *http.Client { return m.client }

func newMockServer(handler http.Handler) *mockServer {
	return &mockServer{
		URL: "http://mock.downloads.f5.invalid",
		client: &http.Client{
			Transport: &mockRoundTripper{
				fn: func(req *http.Request) (*http.Response, error) {
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
					return rec.Result(), nil
				},
			},
		},
	}
}

func TestGetMetadata(t *testing.T) {
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The leading /v1 is required by the gateway. Serving the path without
		// it returns 404 live, so this assertion pins the doubled-v1 shape
		// deliberately; see DownloadsPrefix.
		if r.URL.Path != "/v1/downloads-management/v1/downloads/metadata" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			t.Errorf("missing or bad auth header")
		}
		// Confirm NO 'k' query param sent
		if r.URL.Query().Get("k") != "" {
			t.Errorf("k query param must not be sent to downloads api")
		}

		resp := DownloadsMetadataResponse{}
		resp.Data.ProductFamilies = []ProductFamily{
			{Name: "BIG-IP", DisplayName: "BIG-IP"},
			{Name: "NGINX", DisplayName: "NGINX"},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	c := NewClient("test-tok", server.URL)
	c.HTTPClient = server.Client()

	meta, err := c.GetMetadata(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(meta.Data.ProductFamilies) != 2 {
		t.Errorf("expected 2 product families, got %d", len(meta.Data.ProductFamilies))
	}
}

func TestGetProductVersions(t *testing.T) {
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/BIG-IP/big-ip_v17.x") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}

		resp := ProductVersionsResponse{}
		resp.Data.ProductVersions = []ProductVersion{
			{Name: "17.1.1", ReleaseDate: "2024-05-15"},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	c := NewClient("test-tok", server.URL)
	c.HTTPClient = server.Client()

	ver, err := c.GetProductVersions(context.Background(), "BIG-IP", "big-ip_v17.x")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ver.Data.ProductVersions) != 1 || ver.Data.ProductVersions[0].Name != "17.1.1" {
		t.Errorf("unexpected versions response: %+v", ver)
	}
}

func TestContainerCategories(t *testing.T) {
	rawJSON := `{
		"name": "17.5.1_Virtual-Edition",
		"type": "Release",
		"description": "Virtual Edition Images",
		"releaseDate": "2024-05-15",
		"files": [
			{"name": "BIGIP-17.5.1-0.0.8.ALL-init.ova", "fileSize": 3307290624}
		]
	}`

	var c Container
	if err := json.Unmarshal([]byte(rawJSON), &c); err != nil {
		t.Fatalf("failed to unmarshal container: %v", err)
	}

	if c.Name != "17.5.1_Virtual-Edition" {
		t.Errorf("expected container name 17.5.1_Virtual-Edition, got %s", c.Name)
	}
	if c.Type != "Release" {
		t.Errorf("expected container type Release, got %s", c.Type)
	}
	if c.Description != "Virtual Edition Images" {
		t.Errorf("expected container description Virtual Edition Images, got %s", c.Description)
	}
	if c.GetCategory() != "Virtual Edition (VE)" {
		t.Errorf("expected category Virtual Edition (VE), got %s", c.GetCategory())
	}

	// Test category classifications
	testCases := []struct {
		name     string
		cType    string
		expected string
	}{
		{"17.5.1", "Release", "Base Software & ISO Releases"},
		{"17.5.1_Virtual-Edition", "Release", "Virtual Edition (VE)"},
		{"17.5.1_Tenant_F5OS", "Release", "F5OS Tenant Images"},
		{"17.5.1.6_Tenant_F5OS_Hotfix", "Release", "Hotfixes & Patches"},
		{"GeoLocationUpdates_Pulse", "Patches", "Tools, Telemetry & Diagnostics"},
		{"AWS-Cloud", "Release", "Public Cloud Images"},
		{"Azure-Cloud", "Release", "Public Cloud Images"},
		{"Google-Cloud", "Release", "Public Cloud Images"},
		{"ASM-AttackSignaturesUpdates", "Release", "Security Signatures & Attack Updates"},
		{"BotSignaturesUpdates-Archive", "Release", "Historical Archives"},
		{"ProtocolInspection-LatestUpdate", "Upgrade", "Security Signatures & Attack Updates"},
		{"F5_System_Scanner", "Patches", "Tools, Telemetry & Diagnostics"},
		{"Open-Source", "Release", "Tools, Telemetry & Diagnostics"},
	}

	for _, tc := range testCases {
		cont := Container{Name: tc.name, Type: tc.cType}
		got := cont.GetCategory()
		if got != tc.expected {
			t.Errorf("container %s (%s): expected category %q, got %q", tc.name, tc.cType, tc.expected, got)
		}
	}
}

type mockRoundTripper struct {
	fn func(req *http.Request) (*http.Response, error)
}

func (m *mockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.fn(req)
}

func TestDownloadsClientMethods(t *testing.T) {
	var nilClient *Client
	if nilClient.String() != "<nil>" {
		t.Errorf("nil Client.String() = %q, want <nil>", nilClient.String())
	}
	nilClient.Zero()

	c := NewClientWithKey("tok123", "downloads.example.com", "key123")
	if !strings.Contains(c.String(), "downloads.example.com") {
		t.Errorf("String() missing BaseFQDN: %s", c.String())
	}
	if strings.Contains(c.String(), "tok123") {
		t.Errorf("String() leaked token: %s", c.String())
	}
	if c.GoString() != c.String() {
		t.Errorf("GoString() != String()")
	}

	cEmpty := NewClient("", "")
	if !strings.Contains(cEmpty.String(), "[EMPTY]") {
		t.Errorf("String() should show [EMPTY] for empty token")
	}
	if cEmpty.BaseFQDN != DefaultDownloadsFQDN {
		t.Errorf("BaseFQDN = %s, want %s", cEmpty.BaseFQDN, DefaultDownloadsFQDN)
	}

	c.Zero()
	if c.Token != "" || c.APIKey != "" {
		t.Errorf("Zero() did not clear tokens")
	}
}

func TestGetFileLinks(t *testing.T) {
	server := newMockServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "BIG-IP") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		resp := FileLinksResponse{
			Filename: "BIGIP.iso",
			DownloadLinks: []DownloadLink{
				{Href: "https://cdn.example.com/BIGIP.iso", Region: "us-east"},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	c := NewClient("tok", server.URL)
	c.HTTPClient = server.Client()

	resp, err := c.GetFileLinks(context.Background(), "BIG-IP", "v17", "17.1.0", "Release", "BIGIP.iso", "")
	if err != nil {
		t.Fatalf("GetFileLinks failed: %v", err)
	}
	if len(resp.DownloadLinks) != 1 || resp.DownloadLinks[0].Region != "us-east" {
		t.Errorf("unexpected response: %+v", resp)
	}
}

func TestDoLegacyFallback(t *testing.T) {
	c := NewClientWithKey("tok", "http://primary.invalid", "my-k-param")
	c.HTTPClient = &http.Client{
		Transport: &mockRoundTripper{
			fn: func(req *http.Request) (*http.Response, error) {
				if !strings.Contains(req.URL.String(), LegacySupportFQDN) {
					t.Errorf("expected legacy URL %s, got %s", LegacySupportFQDN, req.URL.String())
				}
				if req.URL.Query().Get("k") != "my-k-param" {
					t.Errorf("expected k=my-k-param, got %s", req.URL.Query().Get("k"))
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"status":"ok"}`)),
					Header:     make(http.Header),
				}, nil
			},
		},
	}

	body, err := c.doLegacyFallback(context.Background(), "/test/path")
	if err != nil {
		t.Fatalf("doLegacyFallback failed: %v", err)
	}
	if string(body) != `{"status":"ok"}` {
		t.Errorf("got %s, want {\"status\":\"ok\"}", string(body))
	}

	c2 := NewClient("tok", "http://primary.invalid")
	c2.HTTPClient = &http.Client{
		Transport: &mockRoundTripper{
			fn: func(req *http.Request) (*http.Response, error) {
				if req.URL.Query().Get("k") != LegacyKParam {
					t.Errorf("expected default LegacyKParam, got %s", req.URL.Query().Get("k"))
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"status":"default"}`)),
					Header:     make(http.Header),
				}, nil
			},
		},
	}
	body2, err := c2.doLegacyFallback(context.Background(), "/test/path")
	if err != nil {
		t.Fatalf("doLegacyFallback failed: %v", err)
	}
	if string(body2) != `{"status":"default"}` {
		t.Errorf("got %s, want {\"status\":\"default\"}", string(body2))
	}
}

func TestDownloadsModels(t *testing.T) {
	pl := ProductLine{Name: "v17", DisplayName: "Version 17.x"}
	if pl.GetTitle() != "Version 17.x" {
		t.Errorf("ProductLine.GetTitle() = %s, want Version 17.x", pl.GetTitle())
	}
	plEmpty := ProductLine{Name: "v17"}
	if plEmpty.GetTitle() != "v17" {
		t.Errorf("ProductLine.GetTitle() = %s, want v17", plEmpty.GetTitle())
	}

	pf := ProductFamily{Name: "BIG-IP", DisplayName: "F5 BIG-IP"}
	if pf.GetTitle() != "F5 BIG-IP" {
		t.Errorf("ProductFamily.GetTitle() = %s, want F5 BIG-IP", pf.GetTitle())
	}
	pfEmpty := ProductFamily{Name: "BIG-IP"}
	if pfEmpty.GetTitle() != "BIG-IP" {
		t.Errorf("ProductFamily.GetTitle() = %s, want BIG-IP", pfEmpty.GetTitle())
	}

	pvr1 := ProductVersionsResponse{Versions: []ProductVersion{{Name: "17.1.0"}}}
	if len(pvr1.GetVersions()) != 1 {
		t.Errorf("GetVersions() len = %d, want 1", len(pvr1.GetVersions()))
	}
	pvr2 := ProductVersionsResponse{}
	pvr2.Data.ProductVersions = []ProductVersion{{Name: "16.1.0"}}
	if len(pvr2.GetVersions()) != 1 || pvr2.GetVersions()[0].Name != "16.1.0" {
		t.Errorf("GetVersions() from Data failed")
	}

	dl1 := DownloadLink{Region: "us-west", Location: "Oregon"}
	if dl1.GetRegion() != "us-west" {
		t.Errorf("GetRegion() = %s, want us-west", dl1.GetRegion())
	}
	dl2 := DownloadLink{Location: "Frankfurt"}
	if dl2.GetRegion() != "Frankfurt" {
		t.Errorf("GetRegion() = %s, want Frankfurt", dl2.GetRegion())
	}

	var nilDl *DownloadLink
	if _, ok := nilDl.ExpirationTime(); ok {
		t.Errorf("nilDl.ExpirationTime() ok = true, want false")
	}
	dlRFC := DownloadLink{ExpiresAt: "2030-01-01T00:00:00Z"}
	if _, ok := dlRFC.ExpirationTime(); !ok {
		t.Errorf("RFC3339 ExpirationTime failed")
	}
	dlNoTZ := DownloadLink{ExpiresAt: "2030-01-01T00:00:00"}
	if _, ok := dlNoTZ.ExpirationTime(); !ok {
		t.Errorf("NoTZ ExpirationTime failed")
	}
	dlUnix := DownloadLink{ExpiresAt: "1893456000"}
	if _, ok := dlUnix.ExpirationTime(); !ok {
		t.Errorf("Unix ExpirationTime failed")
	}
	dlAWS := DownloadLink{Href: "https://cdn.example.com/file.iso?Expires=1893456000"}
	if _, ok := dlAWS.ExpirationTime(); !ok {
		t.Errorf("AWS Query ExpirationTime failed")
	}
	dlAmz := DownloadLink{Href: "https://cdn.example.com/file.iso?X-Amz-Date=20300101T000000Z&X-Amz-Expires=3600"}
	if _, ok := dlAmz.ExpirationTime(); !ok {
		t.Errorf("AWS X-Amz ExpirationTime failed")
	}

	flr1 := FileLinksResponse{DownloadLinks: []DownloadLink{{Region: "eu-central"}}}
	if len(flr1.GetLinks()) != 1 {
		t.Errorf("GetLinks() from root failed")
	}
	flr2 := FileLinksResponse{}
	flr2.Data.DownloadLinks = []DownloadLink{{Region: "ap-southeast"}}
	if len(flr2.GetLinks()) != 1 {
		t.Errorf("GetLinks() from Data failed")
	}

	flrHashes := FileLinksResponse{
		MD5: "d41d8cd98f00b204e9800998ecf8427e",
		Meta: map[string]any{
			"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
	}
	flrHashes.Data.Hashes = []HashItem{{Algorithm: "sha512", Value: "cf83e135"}}
	hashes := flrHashes.GetAllHashes()
	if len(hashes) != 3 {
		t.Errorf("GetAllHashes() count = %d, want 3", len(hashes))
	}
}

func TestDoGetWithFallback_Primary404IsTerminalAndRedacted(t *testing.T) {
	const secretTok = "secret-bearer-token-404"
	const secretKey = "secret-api-key-404"

	primaryCalls := 0
	fallbackCalls := 0

	c := NewClientWithKey(secretTok, DefaultDownloadsFQDN, secretKey)
	c.HTTPClient = &http.Client{
		Transport: &mockRoundTripper{
			fn: func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == LegacySupportFQDN {
					fallbackCalls++
					return nil, errors.New("fallback should not be called on primary 404")
				}
				primaryCalls++
				if req.URL.Query().Get("k") != "" {
					t.Errorf("primary request unexpectedly included k query param")
				}
				body := `{"fault":{"faultstring":"no route for /v1/downloads-management/v1/downloads/metadata; echoed=` + secretTok + `"}}`
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader(body)),
					Header:     make(http.Header),
				}, nil
			},
		},
	}

	_, err := c.GetMetadata(context.Background())
	if err == nil {
		t.Fatal("expected error on primary 404, got nil")
	}
	if primaryCalls != 1 {
		t.Errorf("primaryCalls = %d, want 1", primaryCalls)
	}
	if fallbackCalls != 0 {
		t.Errorf("fallbackCalls = %d, want 0 (404 on primary must be terminal)", fallbackCalls)
	}

	msg := err.Error()
	if !strings.Contains(msg, DefaultDownloadsFQDN) || !strings.Contains(msg, "404") {
		t.Errorf("expected primary host and 404 in error, got: %s", msg)
	}
	if !strings.Contains(msg, "no route for") {
		t.Errorf("expected sanitized response body excerpt in error, got: %s", msg)
	}
	if strings.Contains(msg, secretTok) || strings.Contains(msg, secretKey) {
		t.Errorf("error leaked secret token or API key: %s", msg)
	}
	if !strings.Contains(msg, "[REDACTED]") {
		t.Errorf("expected [REDACTED] marker for echoed token, got: %s", msg)
	}
}

func TestDoGetWithFallback_Primary403Fallback200(t *testing.T) {
	const secretTok = "secret-bearer-token-403-ok"
	const secretKey = "custom-k-param-403-ok"

	var hosts []string
	c := NewClientWithKey(secretTok, DefaultDownloadsFQDN, secretKey)
	c.HTTPClient = &http.Client{
		Transport: &mockRoundTripper{
			fn: func(req *http.Request) (*http.Response, error) {
				hosts = append(hosts, req.URL.Host)
				if req.URL.Host == DefaultDownloadsFQDN {
					if req.URL.Query().Get("k") != "" {
						t.Errorf("primary request must not send k param")
					}
					return &http.Response{
						StatusCode: http.StatusForbidden,
						Body:       io.NopCloser(strings.NewReader(`{"message":"forbidden on primary"}`)),
						Header:     make(http.Header),
					}, nil
				}
				if req.URL.Host == LegacySupportFQDN {
					if req.URL.Query().Get("k") != secretKey {
						t.Errorf("fallback k = %q, want %q", req.URL.Query().Get("k"), secretKey)
					}
					if req.Header.Get("Authorization") != "Bearer "+secretTok {
						t.Errorf("fallback missing bearer auth header")
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"data":{"productFamilies":[{"name":"BIG-IP","displayName":"BIG-IP"}]}}`)),
						Header:     make(http.Header),
					}, nil
				}
				return nil, errors.New("unexpected host: " + req.URL.Host)
			},
		},
	}

	meta, err := c.GetMetadata(context.Background())
	if err != nil {
		t.Fatalf("expected fallback success, got error: %v", err)
	}
	if len(hosts) != 2 || hosts[0] != DefaultDownloadsFQDN || hosts[1] != LegacySupportFQDN {
		t.Errorf("unexpected request sequence: %v", hosts)
	}
	if len(meta.Data.ProductFamilies) != 1 || meta.Data.ProductFamilies[0].Name != "BIG-IP" {
		t.Errorf("unexpected metadata response: %+v", meta)
	}
}

func TestDoGetWithFallback_Primary403Fallback404SurfacesBothAndRedacts(t *testing.T) {
	cases := []struct {
		name   string
		apiKey string
		secret string
	}{
		{name: "explicit APIKey", apiKey: "custom-secret-k-value", secret: "custom-secret-k-value"},
		{name: "default LegacyKParam", apiKey: "", secret: LegacyKParam},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const secretTok = "secret-bearer-token-both-fail"
			c := NewClientWithKey(secretTok, DefaultDownloadsFQDN, tc.apiKey)
			c.HTTPClient = &http.Client{
				Transport: &mockRoundTripper{
					fn: func(req *http.Request) (*http.Response, error) {
						if req.URL.Host == DefaultDownloadsFQDN {
							return &http.Response{
								StatusCode: http.StatusForbidden,
								Body:       io.NopCloser(strings.NewReader(`{"error":"not entitled","token":"` + secretTok + `"}`)),
								Header:     make(http.Header),
							}, nil
						}
						if req.URL.Host == LegacySupportFQDN {
							body := `{"fault":{"faultstring":"Unable to identify proxy for host: support and url: /downloads-management/v1/downloads/metadata?k=` + tc.secret + `","detail":{"errorcode":"messaging.adaptors.http.flow.ApplicationNotFound","token":"` + secretTok + `"}}}`
							return &http.Response{
								StatusCode: http.StatusNotFound,
								Body:       io.NopCloser(strings.NewReader(body)),
								Header:     make(http.Header),
							}, nil
						}
						return nil, errors.New("unexpected host: " + req.URL.Host)
					},
				},
			}

			_, err := c.GetMetadata(context.Background())
			if err == nil {
				t.Fatal("expected error when both primary 403 and fallback 404 fail")
			}

			msg := err.Error()
			// Must surface primary failure (host + status + body)
			if !strings.Contains(msg, DefaultDownloadsFQDN) || !strings.Contains(msg, "403") || !strings.Contains(msg, "not entitled") {
				t.Errorf("expected primary host, 403, and body in error, got: %s", msg)
			}
			// Must surface fallback failure (redacted URL + status + body)
			wantFallbackURL := "https://" + LegacySupportFQDN + DownloadsPrefix + "/metadata?k=[REDACTED]"
			if !strings.Contains(msg, wantFallbackURL) || !strings.Contains(msg, "404") || !strings.Contains(msg, "ApplicationNotFound") {
				t.Errorf("expected redacted fallback URL (%s), 404, and body in error, got: %s", wantFallbackURL, msg)
			}
			// Must never leak token or API key / LegacyKParam
			if strings.Contains(msg, secretTok) {
				t.Errorf("error leaked bearer token: %s", msg)
			}
			if strings.Contains(msg, tc.secret) {
				t.Errorf("error leaked API key / LegacyKParam: %s", msg)
			}
			if strings.Contains(msg, LegacyKParam) {
				t.Errorf("error leaked LegacyKParam: %s", msg)
			}
		})
	}
}

func TestDoLegacyFallback_TransportErrorRedactsKAndAPIKey(t *testing.T) {
	const secretTok = "secret-bearer-transport"
	const secretKey = "super-secret-k-param-xyz"

	t.Run("via doGetWithFallback primary 403 then fallback transport error", func(t *testing.T) {
		c := NewClientWithKey(secretTok, DefaultDownloadsFQDN, secretKey)
		c.HTTPClient = &http.Client{
			Transport: &mockRoundTripper{
				fn: func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == DefaultDownloadsFQDN {
						return &http.Response{
							StatusCode: http.StatusForbidden,
							Body:       io.NopCloser(strings.NewReader(`{"message":"account lacks entitlement"}`)),
							Header:     make(http.Header),
						}, nil
					}
					return nil, errors.New("dial tcp 198.51.100.1:443: connect: connection refused for key=" + secretKey + " token=" + secretTok)
				},
			},
		}

		_, err := c.GetMetadata(context.Background())
		if err == nil {
			t.Fatal("expected error on fallback transport failure")
		}
		msg := err.Error()
		if !strings.Contains(msg, DefaultDownloadsFQDN) || !strings.Contains(msg, "403") {
			t.Errorf("expected primary 403 preserved in error, got: %s", msg)
		}
		if !strings.Contains(msg, "https://"+LegacySupportFQDN+DownloadsPrefix+"/metadata?k=[REDACTED]") {
			t.Errorf("expected redacted fallback URL in error, got: %s", msg)
		}
		if strings.Contains(msg, secretKey) || strings.Contains(msg, secretTok) || strings.Contains(msg, LegacyKParam) {
			t.Errorf("error leaked secret in transport error: %s", msg)
		}
	})

	t.Run("direct url.Error from RoundTrip preserves errors.Is without unwrapping raw URL", func(t *testing.T) {
		c := NewClientWithKey(secretTok, DefaultDownloadsFQDN, secretKey)
		c.HTTPClient = &http.Client{
			Transport: &mockRoundTripper{
				fn: func(req *http.Request) (*http.Response, error) {
					return nil, &url.Error{
						Op:  "Get",
						URL: req.URL.String(),
						Err: context.DeadlineExceeded,
					}
				},
			},
		}

		_, err := c.doLegacyFallback(context.Background(), "/test/path")
		if err == nil {
			t.Fatal("expected error")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("expected errors.Is(err, context.DeadlineExceeded) to be true, got %v", err)
		}
		if unwrapped := errors.Unwrap(err); unwrapped != nil {
			t.Errorf("expected errors.Unwrap(err) == nil so raw *url.Error cannot leak, got %v", unwrapped)
		}
		msg := err.Error()
		if strings.Contains(msg, secretKey) || strings.Contains(msg, secretTok) {
			t.Errorf("error leaked secret: %s", msg)
		}
		if !strings.Contains(msg, "https://"+LegacySupportFQDN+"/test/path?k=[REDACTED]") {
			t.Errorf("expected redacted query param in error, got: %s", msg)
		}
	})
}

func TestDoGetWithFallback_PrimaryReadErrorAndCanceledContext(t *testing.T) {
	t.Run("primary 200 read error surfaces primary failure instead of nil", func(t *testing.T) {
		c := NewClientWithKey("tok", DefaultDownloadsFQDN, "k")
		c.AutoFallback = false
		c.HTTPClient = &http.Client{
			Transport: &mockRoundTripper{
				fn: func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(errReader{}),
						Header:     make(http.Header),
					}, nil
				},
			},
		}

		_, err := c.GetMetadata(context.Background())
		if err == nil {
			t.Fatal("expected error when reading 200 response body fails, got nil")
		}
		if !strings.Contains(err.Error(), DefaultDownloadsFQDN) || !strings.Contains(err.Error(), "200") {
			t.Errorf("expected primary host and 200 read failure detail, got: %v", err)
		}
	})

	t.Run("canceled context skips fallback and preserves context.Canceled", func(t *testing.T) {
		fallbackCalled := false
		c := NewClientWithKey("tok", DefaultDownloadsFQDN, "k")
		c.HTTPClient = &http.Client{
			Transport: &mockRoundTripper{
				fn: func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == LegacySupportFQDN {
						fallbackCalled = true
					}
					return nil, context.Canceled
				},
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.GetMetadata(ctx)
		if err == nil {
			t.Fatal("expected error on canceled context")
		}
		if fallbackCalled {
			t.Errorf("fallback should not be called when context is canceled")
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("expected errors.Is(err, context.Canceled) = true, got %v", err)
		}
	})

	t.Run("long error body scrubs token before truncating", func(t *testing.T) {
		const secretTok = "very-secret-boundary-token-0123456789"
		prefix := strings.Repeat("a", maxErrorBodyExcerptBytes-10)
		body := prefix + secretTok + strings.Repeat("b", 200)

		c := NewClientWithKey(secretTok, DefaultDownloadsFQDN, "k")
		c.HTTPClient = &http.Client{
			Transport: &mockRoundTripper{
				fn: func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Body:       io.NopCloser(strings.NewReader(body)),
						Header:     make(http.Header),
					}, nil
				},
			},
		}

		_, err := c.GetMetadata(context.Background())
		if err == nil {
			t.Fatal("expected error")
		}
		msg := err.Error()
		if strings.Contains(msg, secretTok) || strings.Contains(msg, "very-secret-boundary") {
			t.Errorf("partial or full token leaked across truncation boundary: %s", msg)
		}
		if !strings.HasSuffix(msg, "...") {
			t.Errorf("expected truncated excerpt suffix '...', got: %s", msg)
		}
	})
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("simulated stream read error")
}
