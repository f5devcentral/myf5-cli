package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"myf5-cli/pkg/client"
)

type pipeApplianceTLSEnv struct {
	Host        string
	CACertPath  string
	WrongCAPath string
	LeafPinHex  string
	WrongPinHex string
}

type testBufferedPipeConn struct {
	rCh       <-chan []byte
	wCh       chan<- []byte
	rClosed   <-chan struct{}
	wClosed   chan struct{}
	closeOnce sync.Once
	readBuf   []byte
}

func newTestBufferedPipePair() (net.Conn, net.Conn) {
	ch1 := make(chan []byte, 1024)
	ch2 := make(chan []byte, 1024)
	closed1 := make(chan struct{})
	closed2 := make(chan struct{})
	c1 := &testBufferedPipeConn{rCh: ch1, wCh: ch2, rClosed: closed1, wClosed: closed2}
	c2 := &testBufferedPipeConn{rCh: ch2, wCh: ch1, rClosed: closed2, wClosed: closed1}
	return c1, c2
}

func (c *testBufferedPipeConn) Read(b []byte) (int, error) {
	if len(c.readBuf) > 0 {
		n := copy(b, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	select {
	case data, ok := <-c.rCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(b, data)
		if n < len(data) {
			c.readBuf = data[n:]
		}
		return n, nil
	default:
	}
	select {
	case data, ok := <-c.rCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(b, data)
		if n < len(data) {
			c.readBuf = data[n:]
		}
		return n, nil
	case <-c.rClosed:
		select {
		case data, ok := <-c.rCh:
			if ok {
				n := copy(b, data)
				if n < len(data) {
					c.readBuf = data[n:]
				}
				return n, nil
			}
		default:
		}
		return 0, io.EOF
	}
}

func (c *testBufferedPipeConn) Write(b []byte) (int, error) {
	select {
	case <-c.wClosed:
		return 0, io.ErrClosedPipe
	default:
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	select {
	case c.wCh <- cp:
		return len(b), nil
	case <-c.wClosed:
		return 0, io.ErrClosedPipe
	}
}

func (c *testBufferedPipeConn) Close() error {
	c.closeOnce.Do(func() { close(c.wClosed) })
	return nil
}

func (c *testBufferedPipeConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}
}
func (c *testBufferedPipeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}
}
func (c *testBufferedPipeConn) SetDeadline(time.Time) error      { return nil }
func (c *testBufferedPipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testBufferedPipeConn) SetWriteDeadline(time.Time) error { return nil }

func startPipeApplianceTLS(
	t *testing.T,
	handler http.Handler,
	selfSigned bool,
	dnsName string,
	fallbackDialer func(context.Context, string, string) (net.Conn, error),
) pipeApplianceTLSEnv {
	t.Helper()
	client.ClearGlobalProxy()
	t.Cleanup(client.ClearGlobalProxy)
	t.Setenv("NO_PROXY", "*")
	for _, k := range []string{"MYF5_PROXY", "F5_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, "")
	}

	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed generating CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-appliance-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("failed creating CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("failed parsing CA cert: %v", err)
	}

	wrongCAPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed generating wrong CA key: %v", err)
	}
	wrongCADER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &wrongCAPriv.PublicKey, wrongCAPriv)
	if err != nil {
		t.Fatalf("failed creating wrong CA cert: %v", err)
	}

	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatalf("failed writing CA bundle: %v", err)
	}
	wrongCAPath := filepath.Join(tmpDir, "wrong-ca.pem")
	if err := os.WriteFile(wrongCAPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wrongCADER}), 0600); err != nil {
		t.Fatalf("failed writing wrong CA bundle: %v", err)
	}

	srvPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed generating server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var srvDER []byte
	if selfSigned {
		srvTmpl.BasicConstraintsValid = true
		srvDER, err = x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, &srvPriv.PublicKey, srvPriv)
	} else {
		srvDER, err = x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvPriv.PublicKey, caPriv)
	}
	if err != nil {
		t.Fatalf("failed creating server cert: %v", err)
	}
	srvKeyBytes, err := x509.MarshalECPrivateKey(srvPriv)
	if err != nil {
		t.Fatalf("failed marshaling server key: %v", err)
	}
	srvTLSCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyBytes}),
	)
	if err != nil {
		t.Fatalf("failed creating server TLS keypair: %v", err)
	}

	sum := sha256.Sum256(srvDER)
	leafPinHex := hex.EncodeToString(sum[:])

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvTLSCert},
		NextProtos:   []string{"http/1.1"},
	}

	targetAddr := net.JoinHostPort(dnsName, "443")
	client.SetDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != targetAddr {
			if fallbackDialer != nil {
				return fallbackDialer(ctx, network, addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
		c1, c2 := newTestBufferedPipePair()
		go func() {
			tlsConn := tls.Server(c2, tlsCfg)
			defer tlsConn.Close()
			req, err := http.ReadRequest(bufio.NewReader(tlsConn))
			if err != nil {
				return
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			resp := rec.Result()
			resp.Close = true
			_ = resp.Write(tlsConn)
		}()
		return c1, nil
	})
	t.Cleanup(func() { client.SetDialContext(nil) })

	return pipeApplianceTLSEnv{
		Host:        dnsName,
		CACertPath:  caPath,
		WrongCAPath: wrongCAPath,
		LeafPinHex:  leafPinHex,
		WrongPinHex: strings.Repeat("f", 64),
	}
}

func TestDetectHATargets_SelfSignedDefaultAndStrictTLS(t *testing.T) {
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

	t.Run("self-signed HTTPS succeeds by default and rejects under strictTLS or env", func(t *testing.T) {
		env := startPipeApplianceTLS(t, handler, true, "ha-self.lab", nil)

		// Default: strictTLS=false succeeds against self-signed BIG-IP
		targets := detectHATargets(context.Background(), env.Host, "BIG-IP", "admin", "ValidPass123", nil, "", "", 0, true, true, false, "", "")
		if len(targets) != 2 || targets[1].Host != "10.0.0.11" {
			t.Fatalf("expected 2 HA targets by default against self-signed HTTPS, got %+v", targets)
		}

		// strictTLS=true rejects untrusted self-signed cert and falls back to [self]
		strictTargets := detectHATargets(context.Background(), env.Host, "BIG-IP", "admin", "ValidPass123", nil, "", "", 0, true, true, true, "", "")
		if len(strictTargets) != 1 || strictTargets[0].Host != env.Host {
			t.Fatalf("expected strictTLS to reject self-signed cert and return [self], got %+v", strictTargets)
		}

		// MYF5_STRICT_APPLIANCE_TLS=1 rejects untrusted self-signed cert
		t.Setenv("MYF5_STRICT_APPLIANCE_TLS", "1")
		envStrictTargets := detectHATargets(context.Background(), env.Host, "BIG-IP", "admin", "ValidPass123", nil, "", "", 0, true, true, false, "", "")
		if len(envStrictTargets) != 1 {
			t.Fatalf("expected MYF5_STRICT_APPLIANCE_TLS=1 to reject self-signed cert, got %+v", envStrictTargets)
		}

		// Valid TLS pin succeeds even with strictTLS=true and MYF5_STRICT_APPLIANCE_TLS=1
		pinTargets := detectHATargets(context.Background(), env.Host, "BIG-IP", "admin", "ValidPass123", nil, "", "", 0, true, true, true, "", env.LeafPinHex)
		if len(pinTargets) != 2 {
			t.Fatalf("expected valid tlsPin to discover 2 HA targets, got %+v", pinTargets)
		}

		// Wrong TLS pin fails
		badPinTargets := detectHATargets(context.Background(), env.Host, "BIG-IP", "admin", "ValidPass123", nil, "", "", 0, true, true, false, "", env.WrongPinHex)
		if len(badPinTargets) != 1 {
			t.Fatalf("expected wrong tlsPin to reject peer detection, got %+v", badPinTargets)
		}
	})

	t.Run("ca-cert succeeds with strictTLS=true and rejects wrong CA", func(t *testing.T) {
		env := startPipeApplianceTLS(t, handler, false, "ha-ca.lab", nil)

		targets := detectHATargets(context.Background(), env.Host, "BIG-IP", "admin", "ValidPass123", nil, "", "", 0, true, true, true, env.CACertPath, "")
		if len(targets) != 2 {
			t.Fatalf("expected valid caCertPath to discover 2 HA targets, got %+v", targets)
		}

		badCATargets := detectHATargets(context.Background(), env.Host, "BIG-IP", "admin", "ValidPass123", nil, "", "", 0, true, true, false, env.WrongCAPath, "")
		if len(badCATargets) != 1 {
			t.Fatalf("expected wrong caCertPath to reject peer detection, got %+v", badCATargets)
		}
	})
}
