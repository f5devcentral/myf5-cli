package bigip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

// HAPeer describes a single member of a BIG-IP high-availability device group,
// as reported by the appliance's own /mgmt/tm/cm/device inventory.
//
// Every field originates from the queried appliance and is therefore untrusted
// input: ManagementAddress is validated by DiscoverHAPeers before it is exposed,
// and callers must never dial a peer whose Reachable flag is false.
type HAPeer struct {
	Name string `json:"name,omitempty"`
	// Hostname is the device's configured hostname. It is informational only and
	// is never used as a connection target.
	Hostname string `json:"hostname,omitempty"`
	// ManagementAddress is the peer's management IP, already run through
	// ValidateHost. Empty when the appliance reported an address this client
	// refuses to dial.
	ManagementAddress string `json:"managementAddress,omitempty"`
	// SelfDevice marks the appliance that answered the query.
	SelfDevice bool `json:"selfDevice"`
	// FailoverState is the device's reported role ("active", "standby", ...).
	// It is reported for operator context only; this tool never changes it.
	FailoverState string `json:"failoverState,omitempty"`
	// Reachable reports whether ManagementAddress passed validation and may be
	// used as a transfer target.
	Reachable bool `json:"reachable"`
	// Note records why a peer was excluded, when it was.
	Note string `json:"note,omitempty"`
}

// DisplayName returns the most useful human label for a peer.
func (p HAPeer) DisplayName() string {
	switch {
	case p.Hostname != "":
		return p.Hostname
	case p.Name != "":
		return p.Name
	default:
		return p.ManagementAddress
	}
}

// HAGroup is the result of auto HA peer detection against a single appliance.
type HAGroup struct {
	// Standalone is true when the appliance is not part of a device group.
	Standalone bool `json:"standalone"`
	// Members lists every device in the group, including the queried appliance.
	Members []HAPeer `json:"members,omitempty"`
}

// Self returns the queried appliance's own entry, if the appliance identified it.
func (g *HAGroup) Self() (HAPeer, bool) {
	if g == nil {
		return HAPeer{}, false
	}
	for _, m := range g.Members {
		if m.SelfDevice {
			return m, true
		}
	}
	return HAPeer{}, false
}

// Peers returns the group members other than the queried appliance that carry a
// validated management address, i.e. the devices an operation may fan out to.
func (g *HAGroup) Peers() []HAPeer {
	if g == nil {
		return nil
	}
	var out []HAPeer
	for _, m := range g.Members {
		if m.SelfDevice || !m.Reachable {
			continue
		}
		out = append(out, m)
	}
	return out
}

// Summary renders a short operator-facing description of the detected group.
func (g *HAGroup) Summary() string {
	if g == nil {
		return "HA peer detection did not run."
	}
	if g.Standalone || len(g.Members) == 0 {
		return "HA peer detection: appliance is standalone (no device group members)."
	}
	var b strings.Builder
	b.WriteString("HA peer detection:\n")
	for _, m := range g.Members {
		role := m.FailoverState
		if role == "" {
			role = "unknown"
		}
		marker := " "
		if m.SelfDevice {
			marker = "*"
		}
		addr := m.ManagementAddress
		if addr == "" {
			addr = "no usable management address"
		}
		b.WriteString(fmt.Sprintf("  %s %-30s %-10s %s\n", marker, m.DisplayName(), role, addr))
		if m.Note != "" {
			b.WriteString(fmt.Sprintf("      note: %s\n", m.Note))
		}
	}
	b.WriteString("  (* = appliance queried; roles are reported only, never changed)\n")
	return b.String()
}

// cmDeviceResponse models the subset of /mgmt/tm/cm/device this package consumes.
type cmDeviceResponse struct {
	Items []struct {
		Name          string `json:"name"`
		Hostname      string `json:"hostname"`
		ManagementIP  string `json:"managementIp"`
		SelfDevice    string `json:"selfDevice"`
		FailoverState string `json:"failoverState"`
	} `json:"items"`
}

// ErrHANotSupported indicates the appliance does not expose a CM device inventory
// (for example BIG-IQ, or a TMOS build without clustering endpoints).
var ErrHANotSupported = errors.New("appliance does not expose /mgmt/tm/cm/device")

// DiscoverHAPeers performs read-only auto HA peer detection against the appliance.
//
// It issues a single GET to /mgmt/tm/cm/device and reports the device group as the
// appliance itself describes it. It never issues a write, never triggers a failover,
// and never changes any device's active/standby role.
//
// Management addresses reported by the appliance are validated with ValidateHost
// before being marked Reachable, so that a compromised or misconfigured appliance
// cannot steer a later transfer at an arbitrary host.
func (c *Client) DiscoverHAPeers(ctx context.Context) (*HAGroup, error) {
	if isBigIQTarget(c.TargetType) {
		return nil, fmt.Errorf("%w: BIG-IQ has no TMOS device group", ErrHANotSupported)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	u := c.BaseURL() + "/mgmt/tm/cm/device"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.doWithAuth(req)
	if err != nil {
		return nil, fmt.Errorf("HA peer detection failed on %s: %w", c.Host, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%w (HTTP 404)", ErrHANotSupported)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return nil, fmt.Errorf("HA peer detection unauthorized on %s (HTTP %d): %s",
			c.Host, resp.StatusCode, summarizeHTTPErrorBody(body))
	case resp.StatusCode != http.StatusOK:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return nil, fmt.Errorf("HA peer detection on %s returned HTTP %d: %s",
			c.Host, resp.StatusCode, summarizeHTTPErrorBody(body))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("failed to read HA device inventory from %s: %w", c.Host, err)
	}

	var parsed cmDeviceResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("failed to parse HA device inventory from %s: %w", c.Host, err)
	}

	group := &HAGroup{}
	for _, item := range parsed.Items {
		peer := HAPeer{
			Name:          strings.TrimSpace(item.Name),
			Hostname:      strings.TrimSpace(item.Hostname),
			SelfDevice:    strings.EqualFold(strings.TrimSpace(item.SelfDevice), "true"),
			FailoverState: strings.ToLower(strings.TrimSpace(item.FailoverState)),
		}

		raw := strings.TrimSpace(item.ManagementIP)
		switch {
		case raw == "":
			peer.Note = "appliance reported no management address"
		default:
			clean, _, vErr := ValidateHost(raw)
			if vErr != nil {
				// Do not echo the rejected value verbatim into operator output.
				peer.Note = fmt.Sprintf("management address rejected by host validation: %v", vErr)
			} else {
				peer.ManagementAddress = clean
				peer.Reachable = true
			}
		}

		group.Members = append(group.Members, peer)
	}

	sort.SliceStable(group.Members, func(i, j int) bool {
		if group.Members[i].SelfDevice != group.Members[j].SelfDevice {
			return group.Members[i].SelfDevice
		}
		return group.Members[i].DisplayName() < group.Members[j].DisplayName()
	})

	group.Standalone = len(group.Members) <= 1
	return group, nil
}
