package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

// loadCustomRootCAs appends PEM certificates from MYF5_CA_BUNDLE or SSL_CERT_FILE
// onto the system certificate pool (crucial on macOS and Windows where Go's
// crypto/x509 ignores SSL_CERT_FILE when corporate TLS inspection is active).
func loadCustomRootCAs() *x509.CertPool {
	caPath := strings.TrimSpace(os.Getenv("MYF5_CA_BUNDLE"))
	if caPath == "" {
		caPath = strings.TrimSpace(os.Getenv("SSL_CERT_FILE"))
	}
	if caPath == "" {
		return nil
	}
	pemBytes, err := os.ReadFile(caPath)
	if err != nil || len(pemBytes) == 0 {
		return nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil
	}
	return pool
}

// SecureTLSConfig returns a tls.Config enforcing TLS 1.2+ with modern PFS/AEAD ciphers
// and Post-Quantum Cryptography (PQC) hybrid key encapsulation mechanisms prioritized.
func SecureTLSConfig(insecureSkipVerify bool) *tls.Config {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify, // #nosec G402 -- isolated to lab appliances when explicitly set
		CipherSuites: []uint16{
			// Prioritize 256-bit AEAD ciphers over 128-bit
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		CurvePreferences: []tls.CurveID{
			// Post-Quantum Cryptography (PQC) hybrid key exchange (FIPS 203 / ML-KEM)
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			// Classical curve fallbacks
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}
	if !insecureSkipVerify {
		if rootCAs := loadCustomRootCAs(); rootCAs != nil {
			cfg.RootCAs = rootCAs
		}
	}
	return cfg
}

// NewProductionTransport returns a hardened http.Transport with explicit phase timeouts and proxy support.
func NewProductionTransport(tlsConfig *tls.Config) *http.Transport {
	return NewProductionTransportWithProxy(tlsConfig, nil)
}

// NewProductionTransportWithProxy returns a hardened http.Transport with explicit proxy configuration.
func NewProductionTransportWithProxy(tlsConfig *tls.Config, explicitProxy *url.URL) *http.Transport {
	return &http.Transport{
		Proxy: ProxyFunc(explicitProxy),
		// Restrict TCP connect and DNS dial phases to prevent slowloris hanging
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			globalProxyMu.RLock()
			d := proxyDialContext
			globalProxyMu.RUnlock()
			return d(ctx, network, addr)
		},
		TLSClientConfig: tlsConfig,
		// Limit TLS negotiation phase duration
		TLSHandshakeTimeout: 10 * time.Second,
		// Bound time spent waiting for server response headers after request is written
		ResponseHeaderTimeout: 30 * time.Second,
		// Timeout waiting for 100-continue before streaming request body
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
	}
}

// SecureTLSConfigWithCerts returns a tls.Config enforcing TLS 1.2+ with modern PFS/AEAD ciphers
// and optional client certificates for mTLS authentication.
func SecureTLSConfigWithCerts(insecureSkipVerify bool, certs ...tls.Certificate) *tls.Config {
	cfg := SecureTLSConfig(insecureSkipVerify)
	if len(certs) > 0 {
		cfg.Certificates = certs
	}
	return cfg
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// LoadClientCertificate loads a TLS client certificate and private key from file paths.
// If keyFile is empty, it attempts to load both the certificate and private key from certFile.
func LoadClientCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	if certFile == "" && keyFile == "" {
		return nil, nil
	}
	if certFile == "" && keyFile != "" {
		return nil, fmt.Errorf("client certificate file is required when private key is provided")
	}

	certBytes, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read client certificate file %s: %w", certFile, err)
	}

	var keyBytes []byte
	if keyFile != "" && keyFile != certFile {
		kb, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read client private key file %s: %w", keyFile, err)
		}
		keyBytes = kb
	} else {
		keyBytes = certBytes
	}
	defer func() {
		if keyBytes != nil && keyFile != certFile {
			zeroBytes(keyBytes)
		}
	}()

	cert, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse client certificate and key: %w", err)
	}
	return &cert, nil
}

// SecureRedirectPolicy validates HTTP redirects to prevent credential leakage and protocol downgrades.
func SecureRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	if len(via) > 0 {
		isCrossHost := !strings.EqualFold(req.URL.Host, via[0].URL.Host)
		isDowngrade := (strings.EqualFold(via[0].URL.Scheme, "https") || strings.EqualFold(via[len(via)-1].URL.Scheme, "https")) && strings.EqualFold(req.URL.Scheme, "http")

		if isDowngrade {
			return fmt.Errorf("refusing insecure HTTP redirect from HTTPS endpoint")
		}

		if isCrossHost {
			req.Header.Del("Authorization")
			req.Header.Del("X-F5-Auth-Token")
			req.Header.Del("X-Auth-Token")

			if _, ok := via[0].URL.Query()["k"]; ok {
				return fmt.Errorf("refusing cross-origin redirect that would leak query credentials")
			}
			if _, ok := req.URL.Query()["k"]; ok {
				return fmt.Errorf("refusing cross-origin redirect that would leak query credentials")
			}
		}
	}
	return nil
}

// NewSecureHTTPClient returns an *http.Client configured with modern TLS and transport settings.
func NewSecureHTTPClient(timeout time.Duration) *http.Client {
	return NewSecureHTTPClientWithCert(timeout, nil)
}

// NewSecureHTTPClientWithCert returns an *http.Client configured with client certificate auth.
func NewSecureHTTPClientWithCert(timeout time.Duration, cert *tls.Certificate) *http.Client {
	var certs []tls.Certificate
	if cert != nil {
		certs = []tls.Certificate{*cert}
	}
	return &http.Client{
		Transport:     NewProductionTransport(SecureTLSConfigWithCerts(false, certs...)),
		Timeout:       timeout,
		CheckRedirect: SecureRedirectPolicy,
	}
}

// NewInsecureHTTPClient returns an *http.Client with InsecureSkipVerify for self-signed BIG-IP lab devices.
func NewInsecureHTTPClient(timeout time.Duration) *http.Client {
	return NewInsecureHTTPClientWithCert(timeout, nil)
}

// NewInsecureHTTPClientWithCert returns an *http.Client with InsecureSkipVerify and client cert auth.
func NewInsecureHTTPClientWithCert(timeout time.Duration, cert *tls.Certificate) *http.Client {
	var certs []tls.Certificate
	if cert != nil {
		certs = []tls.Certificate{*cert}
	}
	// #nosec G402 -- InsecureSkipVerify is purposefully allowed for lab BIG-IPs with self-signed certs
	return &http.Client{
		Transport:     NewProductionTransport(SecureTLSConfigWithCerts(true, certs...)),
		Timeout:       timeout,
		CheckRedirect: SecureRedirectPolicy,
	}
}
