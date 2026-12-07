package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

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
	err := promptWizardHAPeers(context.Background(), reader, &out, "10.0.0.10", "admin", nil, opts)
	return out.String(), opts, err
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
