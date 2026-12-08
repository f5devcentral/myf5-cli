package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"myf5-cli/pkg/bigip"
	"myf5-cli/pkg/progress"
)

// haTarget is one appliance an HA-aware operation will act on.
type haTarget struct {
	Host string
	// Label is the operator-facing name ("bigip-b.lab"), which may differ from Host.
	Label string
	// Role is the device's reported failover state, for display only.
	Role string
	// Discovered is true for a device found by peer detection rather than typed
	// by the operator.
	Discovered bool
}

// detectHATargets performs auto HA peer detection against host and returns the
// list of appliances to operate on.
//
// Detection is strictly read-only: it reads the appliance's device-group
// inventory and never changes any device's active/standby role. When includePeers
// is false the result is always just the host the operator named, but the
// detected group is still printed so the operator can see the box is not
// standalone.
//
// Peers are only ever added when the operator passed --ha-peers, because fanning
// out means replaying the credentials supplied for host against another machine
// that the operator did not name.
func detectHATargets(ctx context.Context, host, targetKind, user, pw string, pwBytes []byte, certPath, certKeyPath string, port int, includePeers bool, quiet bool, strictTLS bool, caCertPath, tlsPin string) []haTarget {
	self := []haTarget{{Host: host, Label: host}}

	if strings.EqualFold(targetKind, "BIG-IQ") {
		if includePeers {
			fmt.Fprintln(os.Stderr, "[WARNING] --ha-peers is only supported for BIG-IP; continuing with the named appliance only.")
		}
		return self
	}

	client, err := bigip.NewClientWithOptions(bigip.ClientOptions{
		Host:           host,
		Port:           port,
		Username:       user,
		Password:       pw,
		PasswordBytes:  pwBytes,
		TargetType:     targetKind,
		SkipTLSVerify:  !strictTLS,
		CACertPath:     caCertPath,
		TLSPinSHA256:   tlsPin,
		ClientCertPath: certPath,
		ClientKeyPath:  certKeyPath,
	})
	if err != nil {
		if includePeers {
			fmt.Fprintf(os.Stderr, "[WARNING] HA peer detection unavailable (%v); continuing with the named appliance only.\n", err)
		}
		return self
	}
	defer client.Zero()

	group, err := client.DiscoverHAPeers(ctx)
	if err != nil {
		// Detection is best-effort: a standalone box, an older build, or a
		// permission-limited account must never block the real operation.
		if includePeers {
			fmt.Fprintf(os.Stderr, "[WARNING] HA peer detection failed (%v); continuing with the named appliance only.\n", err)
		}
		return self
	}

	if group.Standalone {
		if includePeers && !quiet {
			fmt.Println("HA peer detection: appliance is standalone; nothing to fan out to.")
		}
		return self
	}

	if !quiet {
		fmt.Print(group.Summary())
	}

	peers := group.Peers()
	if !includePeers {
		if len(peers) > 0 && !quiet {
			fmt.Printf("Note: %d HA peer(s) detected but not included. Pass --ha-peers to include them.\n\n", len(peers))
		}
		return self
	}

	targets := self
	if s, ok := group.Self(); ok {
		targets[0].Label = s.DisplayName()
		targets[0].Role = s.FailoverState
	}
	for _, p := range peers {
		targets = append(targets, haTarget{
			Host:       p.ManagementAddress,
			Label:      p.DisplayName(),
			Role:       p.FailoverState,
			Discovered: true,
		})
	}

	if len(targets) > 1 && !quiet {
		fmt.Printf("Operating on %d HA group member(s): the named appliance plus %d detected peer(s).\n\n",
			len(targets), len(targets)-1)
	}
	return targets
}

// collectQKViewFromHost generates and downloads a single QKView from one appliance.
//
// It returns false on failure rather than exiting, so that a multi-device HA
// collection continues to the remaining members and reports a combined result.
// Ctrl-C still aborts the whole run immediately.
func collectQKViewFromHost(ctx context.Context, tgt haTarget, requestedFilename, destPath string, keepRemote, multi bool, opts bigip.TransferOptions) bool {
	spinner := progress.NewSpinner(fmt.Sprintf("Generating diagnostic QKView on %s", tgt.Label))
	spinner.Start()

	genLogFn := func(format string, args ...any) {
		spinner.SetMessage(fmt.Sprintf(format, args...))
	}

	remoteFile, genMethod, err := bigip.GenerateQKViewWithFailover(ctx, tgt.Host, requestedFilename, true, opts, genLogFn, func(status string) {
		spinner.SetMessage(status)
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			spinner.Abort("QKView generation cancelled by user.")
			fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
			exitFunc(130)
		}
		spinner.Fail(fmt.Sprintf("QKView generation failed on %s: %v", tgt.Label, err))
		return false
	}
	spinner.Success(fmt.Sprintf("QKView generated on appliance (%s): /var/tmp/qkviews/%s", strings.ToUpper(string(genMethod)), remoteFile))

	destFile := filepath.Join(getDefaultDownloadsDir(), remoteFile)
	if destPath != "" {
		if fi, statErr := os.Stat(destPath); statErr == nil && fi.IsDir() {
			destFile = filepath.Join(destPath, remoteFile)
		} else if multi {
			// A single --dest filename cannot hold several nodes' bundles; keep
			// the appliance-supplied name alongside the requested one.
			destFile = filepath.Join(filepath.Dir(destPath), remoteFile)
		} else {
			destFile = destPath
		}
	}

	bar := progress.NewBar(0, fmt.Sprintf("Downloading diagnostic QKView from %s", tgt.Label))
	dlLogFn := func(format string, args ...any) {
		bar.Abort("Primary transfer method failed")
		fmt.Printf("\n[FALLBACK] "+format+"\n", args...)
		bar = progress.NewBar(0, "Downloading via fallback transfer method")
	}
	savedFile, methodUsed, err := bigip.DownloadFileWithFailover(ctx, tgt.Host, "/var/tmp/qkviews/"+remoteFile, destFile, opts, dlLogFn, func(transferred, total int64) {
		bar.Total = total
		bar.Update(transferred)
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			bar.Abort("QKView download cancelled by user.")
			fmt.Fprintln(os.Stderr, "\n[CANCELLED] Operation aborted by user.")
			exitFunc(130)
		}
		bar.Abort(fmt.Sprintf("Download failed from %s: %v", tgt.Label, err))
		return false
	}
	bar.Finish(fmt.Sprintf("Diagnostic QKView saved (%s) to %s", strings.ToUpper(string(methodUsed)), savedFile))

	if !keepRemote {
		if cleanupErr := bigip.DeleteQKViewWithFailover(ctx, tgt.Host, remoteFile, opts); cleanupErr != nil {
			fmt.Fprintf(os.Stderr, "[WARNING] Failed to clean up appliance temporary file /var/tmp/qkviews/%s on %s: %v\n", remoteFile, tgt.Label, cleanupErr)
		} else {
			fmt.Printf("Appliance temporary file /var/tmp/qkviews/%s cleaned up.\n", remoteFile)
		}
	} else {
		fmt.Printf("Appliance temporary file preserved at /var/tmp/qkviews/%s (--keep-remote).\n", remoteFile)
	}
	return true
}

// describeHATarget renders a per-device banner for a multi-device operation.
func describeHATarget(t haTarget, idx, total int) string {
	if total <= 1 {
		return ""
	}
	role := t.Role
	if role == "" {
		role = "unknown role"
	}
	return fmt.Sprintf("\n=== [%d/%d] %s (%s) ===\n", idx+1, total, t.Label, role)
}
