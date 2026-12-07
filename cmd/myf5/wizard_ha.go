package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"

	"myf5-cli/pkg/bigip"
)

// promptWizardHAPeers runs read-only HA peer detection for Step 1 and asks
// whether the detected peers should be included in the support case.
//
// Peers are included by default: a support case raised against one member of an
// HA pair almost always concerns the pair, and omitting the peer costs the
// engineer a round trip. The operator can still skip them.
//
// Detection and everything it feeds is read-only. Nothing here changes any
// device's active/standby role, and no peer is ever connected to: only the
// metadata the queried appliance already reported is recorded.
//
// A detection failure is never fatal. A standalone appliance, an older build or
// a permission-limited account simply continues the wizard without peer data.
func promptWizardHAPeers(
	ctx context.Context,
	reader *bufio.Reader,
	out io.Writer,
	host, user string,
	pwBytes []byte,
	opts *CaseWizardOptions,
) error {
	if wizardDetectHAPeers == nil {
		return nil
	}

	// Peer detection reads /mgmt/tm/cm/device over iControl REST, which needs a
	// password. When the operator authenticated with an SSH key there is no REST
	// credential to use, so skip silently rather than make them wait for a
	// connection attempt that cannot succeed.
	if len(pwBytes) == 0 {
		return nil
	}

	fmt.Fprintln(out, "Checking for HA peers (read-only)...")
	group, err := wizardDetectHAPeers(ctx, host, user, pwBytes)
	if err != nil {
		// Expected for standalone units and BIG-IQ; keep it quiet and non-fatal.
		fmt.Fprintf(out, "  (HA peer detection unavailable: %v)\n\n", err)
		return nil
	}
	if group == nil || group.Standalone {
		fmt.Fprintln(out, "  No HA peers detected (appliance appears standalone).")
		fmt.Fprintln(out)
		return nil
	}

	peers := group.Peers()
	if len(peers) == 0 {
		// A device group exists but reported no peer this client may use. Say so
		// rather than silently continuing, since it may indicate a config problem.
		fmt.Fprintln(out, "  HA device group detected, but no peer reported a usable management address.")
		for _, m := range group.Members {
			if m.SelfDevice || m.Note == "" {
				continue
			}
			fmt.Fprintf(out, "    - %s: %s\n", m.DisplayName(), m.Note)
		}
		fmt.Fprintln(out)
		return nil
	}

	fmt.Fprintf(out, "\n✓ Detected %d HA peer(s) in this device group:\n", len(peers))
	if self, ok := group.Self(); ok {
		fmt.Fprintf(out, "    * %-28s %-10s %s  (this appliance)\n",
			self.DisplayName(), roleOrUnknown(self.FailoverState), self.ManagementAddress)
	}
	for _, p := range peers {
		fmt.Fprintf(out, "      %-28s %-10s %s\n",
			p.DisplayName(), roleOrUnknown(p.FailoverState), p.ManagementAddress)
	}
	fmt.Fprintln(out, "  (roles are reported only and are never changed by this tool)")

	// promptNavField renders its own "[default]" suffix, so the question text
	// deliberately omits a "[Y/n]" hint to avoid printing two defaults.
	ans, err := promptNavField(reader, out,
		"\nInclude these HA peers in the support case? (y/n)", "y")
	if err != nil {
		return err
	}
	if isNoAnswer(ans) {
		fmt.Fprintln(out, "  Skipping HA peers; the case will reference this appliance only.")
		fmt.Fprintln(out)
		return nil
	}

	applyHAPeersToWizard(group, opts)
	fmt.Fprintf(out, "  Including %d HA peer(s) in the case description.\n\n", len(peers))
	return nil
}

// roleOrUnknown renders a failover state for display.
func roleOrUnknown(role string) string {
	if strings.TrimSpace(role) == "" {
		return "unknown"
	}
	return role
}

// isNoAnswer reports whether a yes/no reply is a decline. Anything else counts
// as acceptance, since the prompt defaults to yes.
func isNoAnswer(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "n", "no":
		return true
	}
	return false
}

// applyHAPeersToWizard records the detected HA group in the case description.
//
// The description is used rather than a dedicated field because the MyF5 case
// schema has no HA peer attribute; this keeps the information in front of the
// support engineer without inventing a non-schema field.
func applyHAPeersToWizard(group *bigip.HAGroup, opts *CaseWizardOptions) {
	if group == nil || opts == nil {
		return
	}

	var b strings.Builder
	b.WriteString("HA device group (auto-detected, read-only):\n")
	if self, ok := group.Self(); ok {
		b.WriteString(fmt.Sprintf("  - %s [%s] %s (appliance this case was raised from)\n",
			self.DisplayName(), roleOrUnknown(self.FailoverState), self.ManagementAddress))
	}
	for _, p := range group.Peers() {
		b.WriteString(fmt.Sprintf("  - %s [%s] %s\n",
			p.DisplayName(), roleOrUnknown(p.FailoverState), p.ManagementAddress))
	}

	if strings.TrimSpace(opts.Description) == "" {
		opts.Description = b.String()
		return
	}
	opts.Description = strings.TrimRight(opts.Description, "\n") + "\n\n" + b.String()
}
