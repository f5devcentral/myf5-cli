package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"myf5-cli/pkg/bigip"
)

func twoNodeGroup() *bigip.HAGroup {
	return &bigip.HAGroup{Members: []bigip.HAPeer{
		{Hostname: "bigip-a.lab", ManagementAddress: "10.0.0.10", SelfDevice: true, FailoverState: "active", Reachable: true},
		{Hostname: "bigip-b.lab", ManagementAddress: "10.0.0.11", FailoverState: "standby", Reachable: true},
	}}
}

// stubHADetect swaps the injectable detector for the duration of a test.
func stubHADetect(t *testing.T, fn func(ctx context.Context, host, user string, pwBytes []byte) (*bigip.HAGroup, error)) {
	t.Helper()
	orig := wizardDetectHAPeers
	t.Cleanup(func() { wizardDetectHAPeers = orig })
	wizardDetectHAPeers = fn
}

func runHAPrompt(t *testing.T, input string, group *bigip.HAGroup, detectErr error) (string, *CaseWizardOptions, error) {
	t.Helper()
	stubHADetect(t, func(context.Context, string, string, []byte) (*bigip.HAGroup, error) {
		return group, detectErr
	})

	var out bytes.Buffer
	opts := &CaseWizardOptions{}
	reader := bufio.NewReader(strings.NewReader(input))
	// A password must be present: detection is skipped without a REST credential.
	err := promptWizardHAPeers(context.Background(), reader, &out, "10.0.0.10", "admin", []byte("pw"), opts)
	return out.String(), opts, err
}

// Without a REST credential (SSH-key auth) detection cannot run, so it must be
// skipped silently rather than stalling the wizard on a doomed connection.
func TestWizardHAPeersSkippedWithoutPassword(t *testing.T) {
	called := false
	stubHADetect(t, func(context.Context, string, string, []byte) (*bigip.HAGroup, error) {
		called = true
		return twoNodeGroup(), nil
	})

	var out bytes.Buffer
	opts := &CaseWizardOptions{}
	reader := bufio.NewReader(strings.NewReader(""))
	if err := promptWizardHAPeers(context.Background(), reader, &out, "10.0.0.10", "admin", nil, opts); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Error("detection must not be attempted without a REST credential")
	}
	if out.String() != "" {
		t.Errorf("expected no output when detection is skipped, got:\n%s", out.String())
	}
}

// Peers are included by default: pressing Enter must accept them.
func TestWizardHAPeersIncludedByDefault(t *testing.T) {
	out, opts, err := runHAPrompt(t, "\n", twoNodeGroup(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "Detected 1 HA peer(s)") {
		t.Errorf("expected the detected peer to be listed, got:\n%s", out)
	}
	if !strings.Contains(opts.Description, "bigip-b.lab") {
		t.Errorf("expected the peer in the description, got:\n%s", opts.Description)
	}
	if !strings.Contains(opts.Description, "bigip-a.lab") {
		t.Errorf("expected the queried appliance in the description, got:\n%s", opts.Description)
	}
}

func TestWizardHAPeersExplicitYes(t *testing.T) {
	for _, in := range []string{"y\n", "Y\n", "yes\n"} {
		_, opts, err := runHAPrompt(t, in, twoNodeGroup(), nil)
		if err != nil {
			t.Fatalf("input %q: unexpected error: %v", in, err)
		}
		if !strings.Contains(opts.Description, "bigip-b.lab") {
			t.Errorf("input %q should include peers, description:\n%s", in, opts.Description)
		}
	}
}

// Declining must leave the case referencing only the queried appliance.
func TestWizardHAPeersSkipOnNo(t *testing.T) {
	for _, in := range []string{"n\n", "N\n", "no\n"} {
		out, opts, err := runHAPrompt(t, in, twoNodeGroup(), nil)
		if err != nil {
			t.Fatalf("input %q: unexpected error: %v", in, err)
		}
		if opts.Description != "" {
			t.Errorf("input %q must not record peers, got description:\n%s", in, opts.Description)
		}
		if !strings.Contains(out, "Skipping HA peers") {
			t.Errorf("input %q should confirm the skip, got:\n%s", in, out)
		}
	}
}

// A standalone appliance must not prompt at all.
func TestWizardHAPeersStandaloneDoesNotPrompt(t *testing.T) {
	group := &bigip.HAGroup{
		Standalone: true,
		Members: []bigip.HAPeer{
			{Hostname: "solo.lab", ManagementAddress: "10.0.0.9", SelfDevice: true, Reachable: true},
		},
	}
	out, opts, err := runHAPrompt(t, "", group, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(out, "Include these HA peers") {
		t.Errorf("standalone appliance must not prompt, got:\n%s", out)
	}
	if opts.Description != "" {
		t.Errorf("standalone appliance must add no description, got:\n%s", opts.Description)
	}
}

// Detection failure must never block the wizard.
func TestWizardHAPeersDetectionFailureIsNonFatal(t *testing.T) {
	out, opts, err := runHAPrompt(t, "", nil, errors.New("appliance does not expose /mgmt/tm/cm/device"))
	if err != nil {
		t.Fatalf("detection failure must not fail the wizard, got: %v", err)
	}
	if !strings.Contains(out, "HA peer detection unavailable") {
		t.Errorf("expected a non-fatal notice, got:\n%s", out)
	}
	if opts.Description != "" {
		t.Errorf("failed detection must add no description, got:\n%s", opts.Description)
	}
}

// A peer whose address was rejected by host validation must be surfaced with
// its reason, never silently dropped and never offered for inclusion.
func TestWizardHAPeersReportsRejectedPeer(t *testing.T) {
	group := &bigip.HAGroup{Members: []bigip.HAPeer{
		{Hostname: "a.lab", ManagementAddress: "10.0.0.10", SelfDevice: true, Reachable: true},
		{Hostname: "b.lab", Reachable: false, Note: "management address rejected by host validation"},
	}}
	out, opts, err := runHAPrompt(t, "", group, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "no peer reported a usable management address") {
		t.Errorf("expected the unusable peer to be reported, got:\n%s", out)
	}
	if !strings.Contains(out, "rejected by host validation") {
		t.Errorf("expected the rejection reason, got:\n%s", out)
	}
	if strings.Contains(out, "Include these HA peers") {
		t.Errorf("must not offer to include an unusable peer, got:\n%s", out)
	}
	if opts.Description != "" {
		t.Errorf("unusable peer must not reach the case, got:\n%s", opts.Description)
	}
}

// A back command must propagate so Step 1 can re-run.
func TestWizardHAPeersBackNavigation(t *testing.T) {
	_, _, err := runHAPrompt(t, ":b\n", twoNodeGroup(), nil)
	if !errors.Is(err, ErrWizardBack) {
		t.Fatalf("expected ErrWizardBack, got %v", err)
	}
}

// Existing description text must be preserved, not overwritten.
func TestApplyHAPeersAppendsToDescription(t *testing.T) {
	opts := &CaseWizardOptions{Description: "Pool members flapping."}
	applyHAPeersToWizard(twoNodeGroup(), opts)

	if !strings.Contains(opts.Description, "Pool members flapping.") {
		t.Errorf("original description lost: %s", opts.Description)
	}
	if !strings.Contains(opts.Description, "bigip-b.lab") {
		t.Errorf("peer missing from description: %s", opts.Description)
	}
}

func TestApplyHAPeersHandlesNils(t *testing.T) {
	applyHAPeersToWizard(nil, &CaseWizardOptions{})
	applyHAPeersToWizard(twoNodeGroup(), nil)
}

// The real detector must be bounded. Without its own timeout, an unroutable
// host stalls the wizard until the whole test binary is killed, which is how
// this first reached CI.
//
// This asserts the bound without spending it: a context that is already past
// its deadline must make detection return immediately rather than begin a
// connection. Burning real wall-clock here would also risk tripping the
// 10s shutdown watchdog that runMain leaves behind in this package.
func TestWizardDetectHAPeersRespectsContextDeadline(t *testing.T) {
	expired, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-expired.Done()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// 203.0.113.0/24 is TEST-NET-3 (RFC 5737): reserved for documentation
		// and guaranteed not to be routed, so a connection cannot succeed.
		_, err := wizardDetectHAPeers(expired, "203.0.113.1", "admin", []byte("pw"))
		if err == nil {
			t.Error("expected an error from an expired context")
		}
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("detection ignored an already-expired context deadline")
	}
}

// The detector must impose its own bound even when handed a context that never
// expires, so a silently-dropping host cannot stall the wizard indefinitely.
func TestWizardDetectHAPeersSetsItsOwnTimeout(t *testing.T) {
	if haDetectTimeout <= 0 {
		t.Fatal("HA detection must carry a positive timeout")
	}
	if haDetectTimeout > 30*time.Second {
		t.Errorf("HA detection timeout %s is too long to keep the wizard responsive", haDetectTimeout)
	}
}

func TestIsNoAnswer(t *testing.T) {
	for _, yes := range []string{"", "y", "Y", "yes", "anything"} {
		if isNoAnswer(yes) {
			t.Errorf("%q should not count as a decline", yes)
		}
	}
	for _, no := range []string{"n", "N", "no", " No "} {
		if !isNoAnswer(no) {
			t.Errorf("%q should count as a decline", no)
		}
	}
}

func TestWizardDetectHAPeers_SelfSignedAndEnvTLS(t *testing.T) {
	const haResp = `{"items":[
		{"name":"bigip-a.lab","hostname":"bigip-a.lab","managementIp":"10.0.0.10","selfDevice":"true","failoverState":"active"},
		{"name":"bigip-b.lab","hostname":"bigip-b.lab","managementIp":"10.0.0.11","selfDevice":"false","failoverState":"standby"}
	]}`
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mgmt/tm/cm/device" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(haResp))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	t.Run("self-signed HTTPS succeeds by default, fails under MYF5_STRICT_APPLIANCE_TLS=1, and honors BIGIP_TLS_PIN", func(t *testing.T) {
		env := startPipeApplianceTLS(t, handler, true, "wiz-ha-self.lab", nil)

		group, err := wizardDetectHAPeers(context.Background(), env.Host, "admin", []byte("ValidPass123"))
		if err != nil {
			t.Fatalf("default wizardDetectHAPeers failed on self-signed HTTPS: %v", err)
		}
		if len(group.Peers()) != 1 {
			t.Fatalf("expected 1 peer, got %d", len(group.Peers()))
		}

		// MYF5_STRICT_APPLIANCE_TLS=1 enforces strict TLS and rejects untrusted self-signed cert
		t.Setenv("MYF5_STRICT_APPLIANCE_TLS", "1")
		if _, err := wizardDetectHAPeers(context.Background(), env.Host, "admin", []byte("ValidPass123")); err == nil {
			t.Fatal("expected wizardDetectHAPeers to fail under MYF5_STRICT_APPLIANCE_TLS=1 for self-signed cert")
		}

		// BIGIP_TLS_PIN succeeds even when MYF5_STRICT_APPLIANCE_TLS=1
		t.Setenv("BIGIP_TLS_PIN", env.LeafPinHex)
		groupPin, err := wizardDetectHAPeers(context.Background(), env.Host, "admin", []byte("ValidPass123"))
		if err != nil {
			t.Fatalf("wizardDetectHAPeers with BIGIP_TLS_PIN failed: %v", err)
		}
		if len(groupPin.Peers()) != 1 {
			t.Fatalf("expected 1 peer with BIGIP_TLS_PIN, got %d", len(groupPin.Peers()))
		}

		// Wrong BIGIP_TLS_PIN fails
		t.Setenv("BIGIP_TLS_PIN", env.WrongPinHex)
		if _, err := wizardDetectHAPeers(context.Background(), env.Host, "admin", []byte("ValidPass123")); !errors.Is(err, bigip.ErrTLSPinMismatch) {
			t.Fatalf("expected ErrTLSPinMismatch, got %v", err)
		}
	})

	t.Run("BIGIP_CA_CERT passes with valid CA and fails with wrong CA", func(t *testing.T) {
		env := startPipeApplianceTLS(t, handler, false, "wiz-ha-ca.lab", nil)

		t.Setenv("BIGIP_CA_CERT", env.CACertPath)
		group, err := wizardDetectHAPeers(context.Background(), env.Host, "admin", []byte("ValidPass123"))
		if err != nil {
			t.Fatalf("wizardDetectHAPeers with BIGIP_CA_CERT failed: %v", err)
		}
		if len(group.Peers()) != 1 {
			t.Fatalf("expected 1 peer with BIGIP_CA_CERT, got %d", len(group.Peers()))
		}

		t.Setenv("BIGIP_CA_CERT", env.WrongCAPath)
		if _, err := wizardDetectHAPeers(context.Background(), env.Host, "admin", []byte("ValidPass123")); err == nil {
			t.Fatal("expected wizardDetectHAPeers with wrong BIGIP_CA_CERT to fail")
		}
	})
}
