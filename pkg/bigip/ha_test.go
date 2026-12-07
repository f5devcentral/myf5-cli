package bigip

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func newHATestClient(t *testing.T, handler http.Handler, targetType string) *Client {
	t.Helper()
	srv := newMockServer(handler)
	c, err := NewClientWithOptions(ClientOptions{
		Host:       srv.URL,
		Username:   "admin",
		Password:   "Str0ng-Pass!x",
		TargetType: targetType,
		Timeout:    10 * time.Second,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClientWithOptions: %v", err)
	}
	return c
}

const twoNodeDeviceJSON = `{"items":[
  {"name":"bigip-a.lab","hostname":"bigip-a.lab","managementIp":"10.1.1.4","selfDevice":"true","failoverState":"active"},
  {"name":"bigip-b.lab","hostname":"bigip-b.lab","managementIp":"10.1.1.5","selfDevice":"false","failoverState":"standby"}
]}`

func TestDiscoverHAPeersTwoNodeGroup(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mgmt/tm/cm/device", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("HA detection must be read-only, got method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(twoNodeDeviceJSON))
	})

	c := newHATestClient(t, mux, "BIG-IP")
	group, err := c.DiscoverHAPeers(context.Background())
	if err != nil {
		t.Fatalf("DiscoverHAPeers: %v", err)
	}
	if group.Standalone {
		t.Error("expected a two-node group to not be standalone")
	}
	if len(group.Members) != 2 {
		t.Fatalf("expected 2 members, got %d", len(group.Members))
	}

	self, ok := group.Self()
	if !ok {
		t.Fatal("expected a self device to be identified")
	}
	if self.Hostname != "bigip-a.lab" || self.FailoverState != "active" {
		t.Errorf("unexpected self device: %+v", self)
	}

	peers := group.Peers()
	if len(peers) != 1 {
		t.Fatalf("expected 1 fan-out peer, got %d", len(peers))
	}
	if peers[0].ManagementAddress != "10.1.1.5" {
		t.Errorf("expected peer address 10.1.1.5, got %q", peers[0].ManagementAddress)
	}
	if !peers[0].Reachable {
		t.Error("expected validated peer to be reachable")
	}
}

func TestDiscoverHAPeersStandalone(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mgmt/tm/cm/device", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"name":"solo.lab","hostname":"solo.lab","managementIp":"10.2.2.2","selfDevice":"true","failoverState":"active"}]}`))
	})

	c := newHATestClient(t, mux, "BIG-IP")
	group, err := c.DiscoverHAPeers(context.Background())
	if err != nil {
		t.Fatalf("DiscoverHAPeers: %v", err)
	}
	if !group.Standalone {
		t.Error("expected single-device inventory to be standalone")
	}
	if len(group.Peers()) != 0 {
		t.Errorf("standalone appliance must yield no fan-out peers, got %d", len(group.Peers()))
	}
}

// A peer whose management address fails host validation must never become a
// transfer target: a compromised appliance could otherwise redirect an upload.
func TestDiscoverHAPeersRejectsMaliciousManagementAddress(t *testing.T) {
	for _, bad := range []string{
		"10.1.1.5 evil.example.com",
		"http://evil.example.com/",
		"10.1.1.5;rm -rf /",
		"-oProxyCommand=curl evil.example.com",
		"",
	} {
		t.Run(strings.ReplaceAll(bad, " ", "_"), func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/mgmt/tm/cm/device", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				body := `{"items":[
                  {"name":"a","hostname":"a","managementIp":"10.1.1.4","selfDevice":"true","failoverState":"active"},
                  {"name":"b","hostname":"b","managementIp":"` + bad + `","selfDevice":"false","failoverState":"standby"}
                ]}`
				_, _ = w.Write([]byte(body))
			})

			c := newHATestClient(t, mux, "BIG-IP")
			group, err := c.DiscoverHAPeers(context.Background())
			if err != nil {
				t.Fatalf("DiscoverHAPeers: %v", err)
			}
			if got := len(group.Peers()); got != 0 {
				t.Fatalf("malicious address %q must yield no usable peer, got %d", bad, got)
			}
			var found bool
			for _, m := range group.Members {
				if m.SelfDevice {
					continue
				}
				found = true
				if m.Reachable {
					t.Errorf("peer with address %q must not be marked reachable", bad)
				}
				if m.ManagementAddress != "" {
					t.Errorf("rejected peer must expose no address, got %q", m.ManagementAddress)
				}
				if m.Note == "" {
					t.Error("rejected peer must carry an explanatory note")
				}
			}
			if !found {
				t.Error("expected the rejected peer to still be listed for operator visibility")
			}
		})
	}
}

func TestDiscoverHAPeersBigIQUnsupported(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mgmt/tm/cm/device", func(w http.ResponseWriter, _ *http.Request) {
		t.Error("BIG-IQ must not be queried for a TMOS device group")
		w.WriteHeader(http.StatusNotFound)
	})

	c := newHATestClient(t, mux, "BIG-IQ")
	if _, err := c.DiscoverHAPeers(context.Background()); err == nil {
		t.Fatal("expected BIG-IQ HA detection to return an error")
	}
}

func TestDiscoverHAPeersNotFoundIsUnsupported(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mgmt/tm/cm/device", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	c := newHATestClient(t, mux, "BIG-IP")
	_, err := c.DiscoverHAPeers(context.Background())
	if err == nil {
		t.Fatal("expected an error for HTTP 404")
	}
	if !strings.Contains(err.Error(), "does not expose") {
		t.Errorf("expected ErrHANotSupported wording, got %v", err)
	}
}

func TestHAGroupSummaryMarksSelfAndRoles(t *testing.T) {
	g := &HAGroup{Members: []HAPeer{
		{Hostname: "bigip-a.lab", ManagementAddress: "10.1.1.4", SelfDevice: true, FailoverState: "active", Reachable: true},
		{Hostname: "bigip-b.lab", ManagementAddress: "10.1.1.5", FailoverState: "standby", Reachable: true},
	}}
	out := g.Summary()
	for _, want := range []string{"bigip-a.lab", "bigip-b.lab", "active", "standby", "never changed"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
}
