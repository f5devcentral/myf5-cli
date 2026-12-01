package f5os

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"myf5-cli/pkg/client"
)

// In-memory net.Listener + dial registry so TLS and SSH tests run cleanly inside
// sandboxes without opening real TCP sockets.
var (
	memMu        sync.Mutex
	memListeners = make(map[string]*memListener)
	memPortSeq   = 20000
)

type memListener struct {
	addr  string
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

type memAddr string

func (a memAddr) Network() string { return "tcp" }
func (a memAddr) String() string  { return string(a) }

func newMemListenerAt(host string, port int) (*memListener, int) {
	memMu.Lock()
	if port == 0 {
		memPortSeq++
		port = memPortSeq
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	l := &memListener{
		addr:  addr,
		conns: make(chan net.Conn),
		done:  make(chan struct{}),
	}
	memListeners[addr] = l
	memMu.Unlock()
	return l, port
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		memMu.Lock()
		if memListeners[l.addr] == l {
			delete(memListeners, l.addr)
		}
		memMu.Unlock()
	})
	return nil
}

func (l *memListener) Addr() net.Addr {
	return memAddr(l.addr)
}

type memPipeHalf struct {
	mu           sync.Mutex
	buf          bytes.Buffer
	closed       bool
	notify       chan struct{}
	closedCh     chan struct{}
	readDeadline time.Time
}

func newMemPipeHalf() *memPipeHalf {
	return &memPipeHalf{
		notify:   make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
}

func (h *memPipeHalf) signal() {
	select {
	case h.notify <- struct{}{}:
	default:
	}
}

func (h *memPipeHalf) write(p []byte) (int, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	n, _ := h.buf.Write(p)
	h.mu.Unlock()
	h.signal()
	return n, nil
}

func (h *memPipeHalf) read(p []byte) (int, error) {
	for {
		h.mu.Lock()
		if h.buf.Len() > 0 {
			n, _ := h.buf.Read(p)
			h.mu.Unlock()
			return n, nil
		}
		if h.closed {
			h.mu.Unlock()
			return 0, io.EOF
		}
		dl := h.readDeadline
		h.mu.Unlock()

		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case <-h.notify:
				timer.Stop()
			case <-h.closedCh:
				timer.Stop()
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		} else {
			select {
			case <-h.notify:
			case <-h.closedCh:
			}
		}
	}
}

func (h *memPipeHalf) close() {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.closedCh)
	}
	h.mu.Unlock()
}

func (h *memPipeHalf) setReadDeadline(t time.Time) {
	h.mu.Lock()
	h.readDeadline = t
	h.mu.Unlock()
	h.signal()
}

type memBufferedConn struct {
	r      *memPipeHalf
	w      *memPipeHalf
	local  net.Addr
	remote net.Addr
}

func newMemBufferedConnPair(addr string) (net.Conn, net.Conn) {
	a2b := newMemPipeHalf()
	b2a := newMemPipeHalf()
	c1 := &memBufferedConn{r: b2a, w: a2b, local: memAddr("127.0.0.1:0"), remote: memAddr(addr)}
	c2 := &memBufferedConn{r: a2b, w: b2a, local: memAddr(addr), remote: memAddr("127.0.0.1:0")}
	return c1, c2
}

func (c *memBufferedConn) Read(p []byte) (int, error)         { return c.r.read(p) }
func (c *memBufferedConn) Write(p []byte) (int, error)        { return c.w.write(p) }
func (c *memBufferedConn) LocalAddr() net.Addr                { return c.local }
func (c *memBufferedConn) RemoteAddr() net.Addr               { return c.remote }
func (c *memBufferedConn) SetReadDeadline(t time.Time) error  { c.r.setReadDeadline(t); return nil }
func (c *memBufferedConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *memBufferedConn) SetDeadline(t time.Time) error      { c.r.setReadDeadline(t); return nil }
func (c *memBufferedConn) Close() error {
	c.w.close()
	c.r.close()
	return nil
}

func memDial(ctx context.Context, network, addr string) (net.Conn, error) {
	memMu.Lock()
	l, ok := memListeners[addr]
	memMu.Unlock()
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connect: connection refused")}
	}
	c1, c2 := newMemBufferedConnPair(addr)
	select {
	case l.conns <- c2:
		return c1, nil
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	case <-l.done:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	}
}

func init() {
	client.SetDialContext(memDial)
}

type testCertBundle struct {
	caPEM       []byte
	serverCert  tls.Certificate
	leafDER     []byte
	fingerprint string
}

func generateTestCertBundle(t *testing.T, selfSigned bool) testCertBundle {
	t.Helper()

	srvPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "f5platform.host"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost", "f5platform.host"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	var issuerCert *x509.Certificate
	var issuerKey any
	var caPEM []byte

	if selfSigned {
		srvTmpl.IsCA = true
		srvTmpl.BasicConstraintsValid = true
		issuerCert = srvTmpl
		issuerKey = srvPriv
	} else {
		caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey CA failed: %v", err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "F5OS Test Root CA"},
			NotBefore:             time.Now().Add(-1 * time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
		if err != nil {
			t.Fatalf("CreateCertificate CA failed: %v", err)
		}
		caCert, err := x509.ParseCertificate(caDER)
		if err != nil {
			t.Fatalf("ParseCertificate CA failed: %v", err)
		}
		caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
		issuerCert = caCert
		issuerKey = caPriv
	}

	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, issuerCert, &srvPriv.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("CreateCertificate server failed: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(srvPriv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey failed: %v", err)
	}
	tlsCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatalf("X509KeyPair failed: %v", err)
	}
	return testCertBundle{
		caPEM:       caPEM,
		serverCert:  tlsCert,
		leafDER:     srvDER,
		fingerprint: FormatCertFingerprintSHA256(srvDER),
	}
}

func startInMemoryTLSServer(t *testing.T, port int, cert tls.Certificate, handler http.Handler) (*httptest.Server, int) {
	t.Helper()
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	l, assignedPort := newMemListenerAt("127.0.0.1", port)
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Listener = l
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(func() {
		srv.Close()
	})
	return srv, assignedPort
}

func TestTLSVerification_StrictPinAndCA(t *testing.T) {
	t.Setenv("MYF5_CA_BUNDLE", "")
	t.Setenv("SSL_CERT_FILE", "")
	t.Setenv("MYF5_STRICT_APPLIANCE_TLS", "")

	// 1. Self-signed server
	selfBundle := generateTestCertBundle(t, true)
	_, port := startInMemoryTLSServer(t, 0, selfBundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Auth-Token", "tok-tls-ok")
		w.Header().Set("Content-Type", MediaTypeYangJSON)
		_, _ = w.Write([]byte(`{"f5-system-version:version":{"service-version":"1.8.2-28311","blade-os-version":"1.8.2-28311"}}`))
	}))

	// A. Strict default MUST reject self-signed cert
	cStrict, err := NewClientWithOptions(ClientOptions{
		Host:     "127.0.0.1",
		Port:     port,
		Username: "admin",
		Password: "SecretPass123",
	})
	if err != nil {
		t.Fatalf("NewClientWithOptions failed: %v", err)
	}
	defer cStrict.Zero()
	if err := cStrict.Login(context.Background()); err == nil {
		t.Fatal("expected strict default TLS verification to reject self-signed certificate")
	}

	// B. Exact SHA-256 leaf pin (colon-separated uppercase with sha256: prefix) MUST succeed
	var colonPairs []string
	for i := 0; i < len(selfBundle.fingerprint); i += 2 {
		colonPairs = append(colonPairs, strings.ToUpper(selfBundle.fingerprint[i:i+2]))
	}
	colonPin := "SHA256:" + strings.Join(colonPairs, ":")
	cPinned, err := NewClientWithOptions(ClientOptions{
		Host:         "127.0.0.1",
		Port:         port,
		Username:     "admin",
		Password:     "SecretPass123",
		TLSPinSHA256: colonPin,
	})
	if err != nil {
		t.Fatalf("NewClientWithOptions with pin failed: %v", err)
	}
	defer cPinned.Zero()
	if err := cPinned.Login(context.Background()); err != nil {
		t.Fatalf("expected matching SHA-256 pin to succeed, got: %v", err)
	}

	// C. Mismatched SHA-256 pin MUST fail with ErrTLSPinMismatch (even if SkipTLSVerify=true!)
	wrongPin := strings.Repeat("a", 64)
	cWrongPin, err := NewClientWithOptions(ClientOptions{
		Host:          "127.0.0.1",
		Port:          port,
		Username:      "admin",
		Password:      "SecretPass123",
		TLSPinSHA256:  wrongPin,
		SkipTLSVerify: true,
	})
	if err != nil {
		t.Fatalf("NewClientWithOptions wrong pin failed: %v", err)
	}
	defer cWrongPin.Zero()
	err = cWrongPin.Login(context.Background())
	if err == nil || !errors.Is(err, ErrTLSPinMismatch) {
		t.Fatalf("expected ErrTLSPinMismatch for wrong pin, got: %v", err)
	}

	// D. Invalid pin format rejected at construction
	if _, err := NewClientWithOptions(ClientOptions{
		Host:         "127.0.0.1",
		Port:         port,
		Username:     "admin",
		Password:     "SecretPass123",
		TLSPinSHA256: "not-a-valid-pin",
	}); err == nil {
		t.Error("expected invalid TLS pin format to be rejected")
	}

	// E. Custom CA bundle (--ca-cert) verification
	caBundle := generateTestCertBundle(t, false)
	_, caPort := startInMemoryTLSServer(t, 0, caBundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Auth-Token", "tok-ca-ok")
		_, _ = w.Write([]byte(`{"f5-system-version:version":{"os-version":"1.8.4-1234"}}`))
	}))

	caFile := filepath.Join(t.TempDir(), "custom-ca.pem")
	if err := os.WriteFile(caFile, caBundle.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	cCA, err := NewClientWithOptions(ClientOptions{
		Host:       "127.0.0.1",
		Port:       caPort,
		Username:   "admin",
		Password:   "SecretPass123",
		CACertPath: caFile,
	})
	if err != nil {
		t.Fatalf("NewClientWithOptions with CACertPath failed: %v", err)
	}
	defer cCA.Zero()
	if err := cCA.Login(context.Background()); err != nil {
		t.Fatalf("expected custom CA cert verification to succeed, got: %v", err)
	}
}

func TestAuthTokenLifecycle_ReuseRefreshLockoutZeroAndRedaction(t *testing.T) {
	bundle := generateTestCertBundle(t, true)

	var basicCount int32
	var token1Expired atomic.Bool
	expectedBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:TopSecret123!"))

	_, port := startInMemoryTLSServer(t, 0, bundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/restconf/data/openconfig-system:system/f5-system-version:version" {
			if r.Header.Get("Authorization") == expectedBasic {
				n := atomic.AddInt32(&basicCount, 1)
				if n == 1 {
					w.Header().Set("X-Auth-Token", "token-v1")
				} else {
					w.Header().Set("X-Auth-Token", "token-v2")
				}
				w.Header().Set("Content-Type", MediaTypeYangJSON)
				_, _ = w.Write([]byte(`{"f5-system-version:version":{"service-version":"1.8.2-28311","blade-os-version":"1.8.2-28311"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ietf-restconf:errors":{"error":[{"error-tag":"access-denied","error-message":"bad credentials"}]}}`))
			return
		}

		if r.URL.Path == "/restconf/data/openconfig-system:system/state" {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("subsequent request must NOT send Basic Auth header")
			}
			tok := r.Header.Get("X-Auth-Token")
			if tok == "token-v1" && !token1Expired.Load() {
				_, _ = w.Write([]byte(`{"openconfig-system:state":{"hostname":"velos-p2","partition-name":"newPartition","partition-id":2}}`))
				return
			}
			if tok == "token-v1" && token1Expired.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if tok == "token-v2" {
				_, _ = w.Write([]byte(`{"openconfig-system:state":{"hostname":"velos-p2","partition-name":"newPartition","partition-id":2}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	c, err := NewClientWithOptions(ClientOptions{
		Host:         "127.0.0.1",
		Port:         port,
		Username:     "admin",
		Password:     "TopSecret123!",
		TLSPinSHA256: bundle.fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Initial Ready logs in via Basic Auth and reuses token-v1 for /state
	info, err := c.Ready(context.Background())
	if err != nil {
		t.Fatalf("Ready failed: %v", err)
	}
	if info.Role != RoleVELOSPartition || info.PartitionID != 2 {
		t.Errorf("unexpected Ready info: %+v", info)
	}
	if got := atomic.LoadInt32(&basicCount); got != 1 {
		t.Errorf("expected 1 Basic Auth login call, got %d", got)
	}
	if !c.HasAuthToken() {
		t.Fatal("expected cached auth token")
	}

	// 2. String() and GoString() MUST redact secrets
	s := c.String()
	gs := c.GoString()
	if strings.Contains(s, "TopSecret123!") || strings.Contains(s, "token-v1") || strings.Contains(gs, "TopSecret123!") {
		t.Fatalf("secret leaked in String/GoString: %s", s)
	}
	if !strings.Contains(s, "Password: [REDACTED]") || !strings.Contains(s, "AuthToken: [REDACTED]") {
		t.Errorf("expected redacted markers in String(): %s", s)
	}

	// 3. Simulate token expiry -> automatic single refresh on HTTP 401
	token1Expired.Store(true)
	status, _, err := c.doYangJSON(context.Background(), http.MethodGet, "openconfig-system:system/state", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("expected 401 token refresh to succeed, got status=%d err=%v", status, err)
	}
	if got := atomic.LoadInt32(&basicCount); got != 2 {
		t.Errorf("expected exactly 2 Basic Auth logins after 1 refresh, got %d", got)
	}

	// 4. Zero() scrubs PasswordBytes and authToken backing memory in place
	pwSlice := c.PasswordBytes
	tokSlice := c.authToken
	c.Zero()
	for i, b := range pwSlice {
		if b != 0 {
			t.Fatalf("PasswordBytes[%d] not scrubbed: %d", i, b)
		}
	}
	for i, b := range tokSlice {
		if b != 0 {
			t.Fatalf("authToken[%d] not scrubbed: %d", i, b)
		}
	}
	if c.Password != "" || c.HasAuthToken() {
		t.Error("expected Password and authToken cleared after Zero()")
	}

	// 5. Lockout caching: 401 on bad password MUST NOT retry on subsequent calls
	var badAttempts int32
	_, badPort := startInMemoryTLSServer(t, 0, bundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&badAttempts, 1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ietf-restconf:errors":{"error":[{"error-tag":"access-denied","error-message":"invalid password"}]}}`))
	}))
	cBad, err := NewClientWithOptions(ClientOptions{
		Host:         "127.0.0.1",
		Port:         badPort,
		Username:     "admin",
		Password:     "WrongPass123",
		TLSPinSHA256: bundle.fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cBad.Zero()

	if err := cBad.Login(context.Background()); err == nil {
		t.Fatal("expected 401 login error")
	}
	if _, err := cBad.GetSystemInfo(context.Background()); err == nil {
		t.Fatal("expected cached login failure on second call")
	}
	if got := atomic.LoadInt32(&badAttempts); got != 1 {
		t.Fatalf("lockout protection violated: expected 1 attempt, got %d", got)
	}

	// 6. Reject zeroed PasswordBytes
	if _, err := NewClientWithOptions(ClientOptions{
		Host:          "127.0.0.1",
		Port:          port,
		Username:      "admin",
		Password:      "ValidPass123",
		PasswordBytes: make([]byte, 12),
	}); err == nil {
		t.Error("expected zeroed PasswordBytes to be rejected")
	}
}

func TestPortAndBasePathSelection_AutoFallback8888To443(t *testing.T) {
	bundle := generateTestCertBundle(t, true)

	// Explicit port 8888 -> /restconf/data
	c8888, err := NewClientWithOptions(ClientOptions{Host: "192.0.2.10", Port: 8888, Password: "Secret123"})
	if err != nil {
		t.Fatal(err)
	}
	defer c8888.Zero()
	if c8888.BasePath != "/restconf/data" || c8888.DataURL("foo") != "https://192.0.2.10:8888/restconf/data/foo" {
		t.Errorf("unexpected :8888 URL: %s", c8888.DataURL("foo"))
	}

	// Explicit port 443 -> /api/data
	c443, err := NewClientWithOptions(ClientOptions{Host: "192.0.2.10", Port: 443, Password: "Secret123"})
	if err != nil {
		t.Fatal(err)
	}
	defer c443.Zero()
	if c443.BasePath != "/api/data" || c443.DataURL("foo") != "https://192.0.2.10/api/data/foo" {
		t.Errorf("unexpected :443 URL: %s", c443.DataURL("foo"))
	}

	// Unspecified port (0): :8888 refuses connection -> automatic fallback to :443 /api/data
	var hit443Path string
	_, _ = startInMemoryTLSServer(t, 443, bundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit443Path = r.URL.Path
		w.Header().Set("X-Auth-Token", "tok-443")
		_, _ = w.Write([]byte(`{"f5-system-version:version":{"os-version":"1.8.4-999","service-version":"1.8.4-999"}}`))
	}))

	cAuto, err := NewClientWithOptions(ClientOptions{
		Host:         "127.0.0.1",
		Port:         0,
		Username:     "admin",
		Password:     "Secret123",
		TLSPinSHA256: bundle.fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cAuto.Zero()

	if err := cAuto.Login(context.Background()); err != nil {
		t.Fatalf("expected auto fallback from :8888 to :443 to succeed, got: %v", err)
	}
	if cAuto.Port != 443 || cAuto.BasePath != "/api/data" {
		t.Errorf("expected client switched to 443 /api/data, got port=%d basePath=%q", cAuto.Port, cAuto.BasePath)
	}
	if hit443Path != "/api/data/openconfig-system:system/f5-system-version:version" {
		t.Errorf("unexpected fallback path: %q", hit443Path)
	}
}

func TestGetSystemInfo_AllPlatformRoles(t *testing.T) {
	bundle := generateTestCertBundle(t, true)

	cases := []struct {
		name        string
		versionJSON string
		stateJSON   string
		compJSON    string
		wantRole    string
		wantProduct string
		wantSerial  string
		wantVer     string
	}{
		{
			name:        "VELOS Chassis Partition",
			versionJSON: `{"f5-system-version:version":{"service-version":"1.8.2-28311","blade-os-version":"1.8.2-28311"}}`,
			stateJSON:   `{"openconfig-system:state":{"partition-name":"newPartition","partition-id":2,"mgmt-ipv4":"10.154.54.60","controller-ipv4":"10.154.54.36","controller-description":"CloudScale Viprion CX410"}}`,
			compJSON:    `{"openconfig-platform:components":{"component":[{"name":"blade-1","state":{"serial-no":"bld425892s","part-no":"200-0444-01","description":"BX110"}},{"name":"blade-2","state":{"serial-no":"bld425891s"}}]}}`,
			wantRole:    RoleVELOSPartition,
			wantProduct: "F5OS-C",
			wantSerial:  "bld425892s",
			wantVer:     "1.8.2-28311",
		},
		{
			name:        "VELOS System Controller",
			versionJSON: `{"f5-system-version:version":{"service-version":"1.8.2-28311","controller-os-version":"1.8.2-28311"}}`,
			stateJSON:   `{"openconfig-system:state":{"hostname":"velos-cc1","controller-description":"VELOS CX410 Chassis"}}`,
			compJSON:    `{"openconfig-platform:components":{"component":[{"name":"chassis","state":{"serial-no":"chs998877s","type":"CHASSIS"}},{"name":"controller-1","state":{"serial-no":"ctl112233s"}}]}}`,
			wantRole:    RoleVELOSController,
			wantProduct: "F5OS-C",
			wantSerial:  "chs998877s",
			wantVer:     "1.8.2-28311",
		},
		{
			name:        "rSeries F5OS-A",
			versionJSON: `{"f5-system-version:version":{"os-version":"1.8.4-14102","service-version":"1.8.4-14102"}}`,
			stateJSON:   `{"openconfig-system:state":{"hostname":"r5900-prod","platform-type":"r5900"}}`,
			compJSON:    `{"openconfig-platform:components":{"component":[{"name":"appliance","state":{"serial-no":"f5-r5900-123456","part-no":"F5-R5900"}}]}}`,
			wantRole:    RoleRSeries,
			wantProduct: "F5OS-A",
			wantSerial:  "f5-r5900-123456",
			wantVer:     "1.8.4-14102",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, port := startInMemoryTLSServer(t, 0, bundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/restconf/data/openconfig-system:system/f5-system-version:version":
					w.Header().Set("X-Auth-Token", "tok-info")
					_, _ = w.Write([]byte(tc.versionJSON))
				case "/restconf/data/openconfig-system:system/state":
					_, _ = w.Write([]byte(tc.stateJSON))
				case "/restconf/data/openconfig-platform:components":
					_, _ = w.Write([]byte(tc.compJSON))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))

			c, err := NewClientWithOptions(ClientOptions{
				Host:         "127.0.0.1",
				Port:         port,
				Username:     "admin",
				Password:     "Secret123",
				TLSPinSHA256: bundle.fingerprint,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Zero()

			info, err := c.GetSystemInfo(context.Background())
			if err != nil {
				t.Fatalf("GetSystemInfo failed: %v", err)
			}
			if info.Role != tc.wantRole {
				t.Errorf("Role = %q, want %q", info.Role, tc.wantRole)
			}
			if info.Product != tc.wantProduct {
				t.Errorf("Product = %q, want %q", info.Product, tc.wantProduct)
			}
			if info.Version != tc.wantVer {
				t.Errorf("Version = %q, want %q", info.Version, tc.wantVer)
			}
			if got := info.PreferredSerialNumber(); got != tc.wantSerial {
				t.Errorf("PreferredSerialNumber() = %q, want %q", got, tc.wantSerial)
			}
			summary := info.Summary()
			if !strings.Contains(summary, tc.wantRole) || !strings.Contains(summary, tc.wantSerial) {
				t.Errorf("Summary missing role or serial:\n%s", summary)
			}
		})
	}
}

func TestQKViewLifecycle_CapturePollCancelDownloadDelete(t *testing.T) {
	bundle := generateTestCertBundle(t, true)
	qkPayload := []byte("\x1f\x8b\x08\x00fake-f5os-qkview-tgz-binary-content")

	var statusCalls int32
	var sawStateGET atomic.Bool
	var sawCancelPOST atomic.Bool
	var downloadedFilePath, downloadedFileName string
	var deletedFilename string

	_, port := startInMemoryTLSServer(t, 0, bundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/restconf/data/openconfig-system:system/f5-system-version:version":
			w.Header().Set("X-Auth-Token", "tok-qk")
			_, _ = w.Write([]byte(`{"f5-system-version:version":{"service-version":"1.8.2-28311","blade-os-version":"1.8.2-28311"}}`))
		case "/restconf/data/openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview/f5-system-diagnostics-qkview:state":
			sawStateGET.Store(true)
			w.WriteHeader(http.StatusGatewayTimeout)
		case "/restconf/data/openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview/f5-system-diagnostics-qkview:capture":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["f5-system-diagnostics-qkview:filename"] != "probe.tgz" {
				t.Errorf("unexpected capture filename: %v", body["f5-system-diagnostics-qkview:filename"])
			}
			if body["f5-system-diagnostics-qkview:exclude-cores"] != true {
				t.Errorf("expected exclude-cores=true")
			}
			_, _ = w.Write([]byte(`{"f5-system-diagnostics-qkview:output":{"result":"Qkview file probe.tgz is being collected.","resultint":0}}`))
		case "/restconf/data/openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview/f5-system-diagnostics-qkview:status":
			n := atomic.AddInt32(&statusCalls, 1)
			var inner string
			if n == 1 {
				inner = `{"Busy":true,"Percent":25,"Status":"collecting","Message":"Collecting subpackages","Filename":"probe.tgz"}`
			} else {
				inner = `{"Busy":false,"Percent":100,"Status":"complete","Message":"Done","Filename":"probe.tgz"}`
			}
			respObj := map[string]any{
				"f5-system-diagnostics-qkview:output": map[string]any{
					"result":    inner,
					"resultint": 0,
				},
			}
			_ = json.NewEncoder(w).Encode(respObj)
		case "/restconf/data/openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview/f5-system-diagnostics-qkview:cancel":
			sawCancelPOST.Store(true)
			_, _ = w.Write([]byte(`{"f5-system-diagnostics-qkview:output":{"result":"Cancelled","resultint":0}}`))
		case "/restconf/data/openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview/f5-system-diagnostics-qkview:list":
			_, _ = w.Write([]byte(`{"f5-system-diagnostics-qkview:output":{"result":"{\"Qkviews\":[{\"Filename\":\"partition2-2:probe.tgz\",\"Date\":\"2026-12-01\",\"Size\":779191841}]}","resultint":0}}`))
		case "/restconf/data/openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview/f5-system-diagnostics-qkview:delete":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			deletedFilename = body["f5-system-diagnostics-qkview:filename"]
			_, _ = w.Write([]byte(`{"f5-system-diagnostics-qkview:output":{"result":"Deleted","resultint":0}}`))
		case "/restconf/data/f5-utils-file-transfer:file/f5-file-download:download-file/f5-file-download:start-download":
			ct := r.Header.Get("Content-Type")
			if !strings.HasPrefix(ct, "multipart/form-data;") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"ietf-restconf:errors":{"error":[{"error-tag":"internal-server-error"}]}}`))
				return
			}
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("ParseMultipartForm failed: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			downloadedFilePath = r.FormValue("file-path")
			downloadedFileName = r.FormValue("file-name")
			if downloadedFilePath != "diags/shared/" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"ietf-restconf:errors":{"error":[{"error-message":"There is no such file type"}]}}`))
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(qkPayload)))
			_, _ = w.Write(qkPayload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	c, err := NewClientWithOptions(ClientOptions{
		Host:         "127.0.0.1",
		Port:         port,
		Username:     "admin",
		Password:     "Secret123",
		TLSPinSHA256: bundle.fingerprint,
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Zero()

	// 1. Capture
	fname, err := c.CaptureQKView(context.Background(), QKViewCaptureOptions{
		Filename:     "probe",
		ExcludeCores: true,
		MaxFileSize:  500,
	})
	if err != nil {
		t.Fatalf("CaptureQKView failed: %v", err)
	}
	if fname != "probe.tgz" {
		t.Errorf("expected probe.tgz, got %q", fname)
	}

	// 2. Poll busy -> complete
	var percents []int
	st, err := c.WaitForQKView(context.Background(), 5*time.Millisecond, func(s QKViewStatus) {
		percents = append(percents, s.Percent)
	})
	if err != nil {
		t.Fatalf("WaitForQKView failed: %v", err)
	}
	if st.Percent != 100 || st.Status != "complete" {
		t.Errorf("unexpected final status: %+v", st)
	}
	if len(percents) < 2 || percents[0] != 25 || percents[len(percents)-1] != 100 {
		t.Errorf("expected [25, 100], got %v", percents)
	}
	if sawStateGET.Load() {
		t.Fatal("client called forbidden GET .../qkview:state endpoint!")
	}

	// 3. ListQKViewsRPC strips partition2-2: prefix
	entries, err := c.ListQKViewsRPC(context.Background())
	if err != nil || len(entries) != 1 || entries[0].Filename != "probe.tgz" {
		t.Fatalf("ListQKViewsRPC unexpected result: entries=%+v err=%v", entries, err)
	}

	// 4. DownloadQKView uses multipart/form-data + file-path=diags/shared/ and writes 0600 file
	outFile := filepath.Join(t.TempDir(), "probe.tgz")
	var dlBytes int64
	saved, err := c.DownloadQKView(context.Background(), "partition2-2:probe.tgz", outFile, func(transferred, total int64) {
		dlBytes = transferred
	})
	if err != nil {
		t.Fatalf("DownloadQKView failed: %v", err)
	}
	if saved != outFile || downloadedFilePath != "diags/shared/" || downloadedFileName != "probe.tgz" {
		t.Errorf("download mismatch: saved=%q path=%q name=%q", saved, downloadedFilePath, downloadedFileName)
	}
	if dlBytes != int64(len(qkPayload)) {
		t.Errorf("expected progress %d, got %d", len(qkPayload), dlBytes)
	}
	gotData, err := os.ReadFile(outFile)
	if err != nil || !bytes.Equal(gotData, qkPayload) {
		t.Fatalf("downloaded file content mismatch: err=%v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(outFile)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Errorf("expected downloaded QKView mode 0600, got %04o", fi.Mode().Perm())
		}
	}

	// 5. DeleteQKView strips partition2-2: prefix
	if err := c.DeleteQKView(context.Background(), "partition2-2:probe.tgz"); err != nil {
		t.Fatalf("DeleteQKView failed: %v", err)
	}
	if deletedFilename != "probe.tgz" {
		t.Errorf("expected bare filename 'probe.tgz' in delete payload, got %q", deletedFilename)
	}

	// 6. Context cancellation while busy triggers best-effort qkview:cancel
	_, cancelPort := startInMemoryTLSServer(t, 0, bundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/restconf/data/openconfig-system:system/f5-system-version:version":
			w.Header().Set("X-Auth-Token", "tok-cancel")
			_, _ = w.Write([]byte(`{"f5-system-version:version":{"service-version":"1.8.2-28311"}}`))
		case "/restconf/data/openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview/f5-system-diagnostics-qkview:status":
			_, _ = w.Write([]byte(`{"f5-system-diagnostics-qkview:output":{"result":"{\"Busy\":true,\"Percent\":12,\"Status\":\"collecting\"}","resultint":0}}`))
		case "/restconf/data/openconfig-system:system/f5-system-diagnostics-qkview:diagnostics/f5-system-diagnostics-qkview:qkview/f5-system-diagnostics-qkview:cancel":
			sawCancelPOST.Store(true)
			_, _ = w.Write([]byte(`{"f5-system-diagnostics-qkview:output":{"result":"Cancelled","resultint":0}}`))
		}
	}))
	cCancel, err := NewClientWithOptions(ClientOptions{
		Host:         "127.0.0.1",
		Port:         cancelPort,
		Username:     "admin",
		Password:     "Secret123",
		TLSPinSHA256: bundle.fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cCancel.Zero()

	ctx, cancel := context.WithCancel(context.Background())
	_, err = cCancel.WaitForQKView(ctx, 20*time.Millisecond, func(s QKViewStatus) {
		cancel()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if !sawCancelPOST.Load() {
		t.Fatal("expected WaitForQKView to call POST .../qkview:cancel on context cancellation")
	}
}

func TestPushPullAndFileListing(t *testing.T) {
	bundle := generateTestCertBundle(t, true)

	localPayload := bytes.Repeat([]byte("F5OS-TENANT-IMAGE-DATA-"), 2048)
	sum512 := sha512.Sum512(localPayload)
	wantSHA512 := hex.EncodeToString(sum512[:])

	var gotMeta map[string]any
	var gotUploadID string
	var gotUploadedBytes []byte
	var gotPullPath, gotPullName string

	_, port := startInMemoryTLSServer(t, 0, bundle.serverCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/restconf/data/openconfig-system:system/f5-system-version:version":
			w.Header().Set("X-Auth-Token", "tok-xfer")
			_, _ = w.Write([]byte(`{"f5-system-version:version":{"service-version":"1.8.2-28311","blade-os-version":"1.8.2-28311"}}`))
		case "/restconf/data/openconfig-system:system/state":
			_, _ = w.Write([]byte(`{"openconfig-system:state":{"partition-name":"p2","partition-id":2}}`))
		case "/restconf/data/f5-utils-file-transfer:file/f5-file-upload-meta-data:upload/start-upload":
			_ = json.NewDecoder(r.Body).Decode(&gotMeta)
			_, _ = w.Write([]byte(`{"f5-file-upload-meta-data:output":{"upload-id":"up-98765"}}`))
		case "/restconf/data/openconfig-system:system/f5-image-upload:image/upload-image":
			gotUploadID = r.Header.Get("file-upload-id")
			if r.Header.Get("X-Auth-Token") != "tok-xfer" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mr, err := r.MultipartReader()
			if err != nil {
				t.Errorf("MultipartReader failed: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			part, err := mr.NextPart()
			if err != nil {
				t.Errorf("NextPart failed: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			gotUploadedBytes, _ = io.ReadAll(part)
			_, _ = w.Write([]byte(`{"result-tag":"uploaded-successfully"}`))
		case "/restconf/data/f5-utils-file-transfer:file/f5-file-download:download-file/f5-file-download:start-download":
			_ = r.ParseMultipartForm(1 << 20)
			gotPullPath = r.FormValue("file-path")
			gotPullName = r.FormValue("file-name")
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("pulled-binary-body"))
		case "/restconf/data/f5-utils-file-transfer:file/list":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req["f5-utils-file-transfer:path"] {
			case "configs":
				w.WriteHeader(http.StatusNoContent)
			case "images/staging":
				_, _ = w.Write([]byte(`{"f5-utils-file-transfer:output":{"entries":[{"name":"cannot access staging. No such file or directory"}]}}`))
			case "images":
				_, _ = w.Write([]byte(`{"f5-utils-file-transfer:output":{"entries":[{"name":"BIGIP-17.1.2.ALL-F5OS.qcow2.zip.bundle"}]}}`))
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		case "/restconf/data/f5-tenant-images:images":
			_, _ = w.Write([]byte(`{"f5-tenant-images:images":{"image":[{"name":"BIGIP-17.1.2.ALL-F5OS.qcow2.zip.bundle","type":"vm-image","status":"replicated"}]}}`))
		case "/restconf/data/f5-tenant-images:images/remove":
			w.WriteHeader(http.StatusOK)
		case "/restconf/data/openconfig-system:system/f5-system-image:image/remove":
			w.WriteHeader(http.StatusOK)
		case "/restconf/data/f5-utils-file-transfer:file/delete":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	c, err := NewClientWithOptions(ClientOptions{
		Host:         "127.0.0.1",
		Port:         port,
		Username:     "admin",
		Password:     "Secret123",
		TLSPinSHA256: bundle.fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Zero()

	// 1. Push (2-step start-upload + streaming upload-image)
	localFile := filepath.Join(t.TempDir(), "BIGIP-17.1.2.ALL-F5OS.tar.bundle")
	if err := os.WriteFile(localFile, localPayload, 0600); err != nil {
		t.Fatal(err)
	}
	var upProgress int64
	remoteDest, err := c.UploadFile(context.Background(), localFile, "", "", func(transferred, total int64) {
		upProgress = transferred
	})
	if err != nil {
		t.Fatalf("UploadFile failed: %v", err)
	}
	if remoteDest != "images/BIGIP-17.1.2.ALL-F5OS.tar.bundle" {
		t.Errorf("unexpected remoteDest: %q", remoteDest)
	}
	if gotMeta["f5-file-upload-meta-data:sha512sum"] != wantSHA512 {
		t.Errorf("SHA-512 mismatch: got %v, want %s", gotMeta["f5-file-upload-meta-data:sha512sum"], wantSHA512)
	}
	if int64(gotMeta["f5-file-upload-meta-data:size"].(float64)) != int64(len(localPayload)) {
		t.Errorf("size mismatch: got %v", gotMeta["f5-file-upload-meta-data:size"])
	}
	if gotMeta["f5-file-upload-meta-data:file-path"] != "images/" {
		t.Errorf("expected images/ for VELOS partition, got %v", gotMeta["f5-file-upload-meta-data:file-path"])
	}
	if gotUploadID != "up-98765" {
		t.Errorf("expected file-upload-id up-98765, got %q", gotUploadID)
	}
	if !bytes.Equal(gotUploadedBytes, localPayload) {
		t.Errorf("uploaded payload mismatch (%d vs %d bytes)", len(gotUploadedBytes), len(localPayload))
	}
	if upProgress != int64(len(localPayload)) {
		t.Errorf("expected upload progress %d, got %d", len(localPayload), upProgress)
	}

	// Verify DefaultUploadDir for rSeries
	if got := DefaultUploadDir(RoleRSeries, "F5OS-A-1.8.4.iso"); got != "images/staging/" {
		t.Errorf("rSeries ISO dir = %q, want images/staging/", got)
	}
	if got := DefaultUploadDir(RoleRSeries, "BIGIP.qcow2.zip.bundle"); got != "images/tenant/" {
		t.Errorf("rSeries tenant dir = %q, want images/tenant/", got)
	}

	// 2. Pull smart path mapping: diags/shared/qkview/foo.tgz -> file-path=diags/shared/, file-name=foo.tgz
	pullDest := filepath.Join(t.TempDir(), "foo.tgz")
	if _, err := c.DownloadFile(context.Background(), "diags/shared/qkview/foo.tgz", pullDest, nil); err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	if gotPullPath != "diags/shared/" || gotPullName != "foo.tgz" {
		t.Errorf("smart pull mapping failed: path=%q name=%q", gotPullPath, gotPullName)
	}

	// 3. ListFiles HTTP 204 -> empty slice
	empty, err := c.ListFiles(context.Background(), "configs")
	if err != nil || len(empty) != 0 {
		t.Errorf("expected empty slice for HTTP 204, got len=%d err=%v", len(empty), err)
	}

	// 4. ListFiles "cannot access" -> ErrRemotePathNotFound
	if _, err := c.ListFiles(context.Background(), "images/staging"); !errors.Is(err, ErrRemotePathNotFound) {
		t.Errorf("expected ErrRemotePathNotFound for cannot access entry, got %v", err)
	}

	// 5. ListFiles normal + ListTenantImages + Remove/Delete helpers
	imgs, err := c.ListFiles(context.Background(), "images")
	if err != nil || len(imgs) != 1 {
		t.Errorf("expected 1 image entry, got %+v err=%v", imgs, err)
	}
	tImgs, err := c.ListTenantImages(context.Background())
	if err != nil || len(tImgs) != 1 || tImgs[0].Status != "replicated" {
		t.Errorf("unexpected tenant images: %+v err=%v", tImgs, err)
	}
	if err := c.RemoveTenantImage(context.Background(), "BIGIP-17.1.2.ALL-F5OS.qcow2.zip.bundle"); err != nil {
		t.Errorf("RemoveTenantImage failed: %v", err)
	}
	if err := c.RemoveSystemImage(context.Background(), "1.8.4"); err != nil {
		t.Errorf("RemoveSystemImage failed: %v", err)
	}
	if err := c.DeleteFile(context.Background(), "images/forbidden.iso"); err == nil {
		t.Error("expected DeleteFile to reject images/ path")
	}
	if err := c.DeleteFile(context.Background(), "configs/backup.xml"); err != nil {
		t.Errorf("DeleteFile configs/ failed: %v", err)
	}
}
