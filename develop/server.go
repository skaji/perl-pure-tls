// Run with "go run develop/server.go <path-to-ca.pem>" on Go 1.18 or later.
// The first output line maps test cases to loopback ports. Each input line
// returns the request count, except "quit" which stops every listener.
package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func key() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	return k
}

func ecKey(curve elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	check(err)
	return k
}

func issue(template, parent *x509.Certificate, subject, signer crypto.Signer) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, subject.Public(), signer)
	check(err)
	cert, err := x509.ParseCertificate(der)
	check(err)
	return cert
}

func certificates(caFile string) map[string]tls.Certificate {
	now := time.Now()
	rootKey, issuerKey, leafKey := key(), key(), key()
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Loopback Root"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		MaxPathLen:            1,
	}
	root = issue(root, root, rootKey, rootKey)
	check(os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o600))

	issuer := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Loopback Intermediate"},
		NotBefore:             root.NotBefore,
		NotAfter:              root.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		MaxPathLenZero:        true,
		SignatureAlgorithm:    x509.SHA384WithRSA,
	}
	issuer = issue(issuer, root, issuerKey, rootKey)
	leaf := func(serial int64, name string, until time.Time) []byte {
		// The CN deliberately matches localhost even in the wrong-host case.
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "localhost"},
			NotBefore:    now.Add(-24 * time.Hour),
			NotAfter:     until,
			DNSNames:     []string{name},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		return issue(template, issuer, leafKey, issuerKey).Raw
	}
	valid := leaf(3, "localhost", root.NotAfter)
	wrong := leaf(4, "other.invalid", root.NotAfter)
	expired := leaf(5, "localhost", now.Add(-time.Hour))
	ip := issue(&x509.Certificate{
		SerialNumber: big.NewInt(10),
		NotBefore:    root.NotBefore,
		NotAfter:     root.NotAfter,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, issuer, leafKey, issuerKey)
	bad := append([]byte(nil), valid...)
	bad[len(bad)-1] ^= 1

	// Offer the peer's own root with the same subject but a different key.
	otherKey := key()
	other := &x509.Certificate{
		SerialNumber:          big.NewInt(6),
		Subject:               root.Subject,
		NotBefore:             root.NotBefore,
		NotAfter:              root.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	other = issue(other, other, otherKey, otherKey)
	otherIssuer := issue(issuer, other, issuerKey, otherKey)
	chain := func(certs ...[]byte) tls.Certificate {
		return tls.Certificate{Certificate: certs, PrivateKey: leafKey}
	}
	// A valid chain paired with a different key fails at CertificateVerify.
	wrongKey := chain(valid, issuer.Raw)
	wrongKey.PrivateKey = otherKey

	// A P-384 intermediate signed with RSA-PSS issues both EC leaf types.
	// Its signature hash is independent of the leaf and the cipher suite.
	ecCAKey := ecKey(elliptic.P384())
	ecCA := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "Loopback EC Intermediate"},
		NotBefore:             root.NotBefore,
		NotAfter:              root.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		MaxPathLenZero:        true,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}
	ecCA = issue(ecCA, root, ecCAKey, rootKey)
	ecLeaf := func(serial int64, curve elliptic.Curve) tls.Certificate {
		private := ecKey(curve)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    root.NotBefore,
			NotAfter:     root.NotAfter,
			DNSNames:     []string{"localhost"},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		cert := issue(template, ecCA, private, ecCAKey)
		return tls.Certificate{Certificate: [][]byte{cert.Raw, ecCA.Raw}, PrivateKey: private}
	}
	p256 := ecLeaf(8, elliptic.P256())
	p384 := ecLeaf(9, elliptic.P384())
	wrongEC := p256
	wrongEC.PrivateKey = ecKey(elliptic.P256())
	pss := chain(valid, issuer.Raw)
	pss.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.PSSWithSHA512}
	return map[string]tls.Certificate{
		"valid":                chain(valid, issuer.Raw),
		"ip":                   chain(ip.Raw, issuer.Raw),
		"tls12":                chain(valid, issuer.Raw),
		"other-alpn":           chain(valid, issuer.Raw),
		"optional-cert":        chain(valid, issuer.Raw),
		"ecdsa-p256":           p256,
		"ecdsa-p384":           p384,
		"retry-p256":           p256,
		"retry-p384":           p384,
		"pss-sha512":           pss,
		"wrong-ec-key":         wrongEC,
		"expired":              chain(expired, issuer.Raw),
		"wrong-host":           chain(wrong, issuer.Raw),
		"untrusted":            chain(valid, otherIssuer.Raw, other.Raw),
		"missing-intermediate": chain(valid),
		"bad-signature":        chain(bad, issuer.Raw),
		"wrong-key":            wrongKey,
	}
}

type connectionID struct{}

type fixture struct {
	requests    uint64
	connections uint64
	ports       map[string]int
}

func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	atomic.AddUint64(&f.requests, 1)
	wantSNI := "localhost"
	if r.URL.Path == "/ip" {
		wantSNI = ""
	}
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.ServerName != wantSNI || r.Proto != "HTTP/1.1" {
		http.Error(w, "unexpected TLS version, SNI or HTTP protocol", http.StatusBadRequest)
		return
	}
	w.Header().Set("X-ALPN", r.TLS.NegotiatedProtocol)
	w.Header().Set("X-Cipher-Suite", tls.CipherSuiteName(r.TLS.CipherSuite))
	switch r.URL.Path {
	case "/redirect":
		http.Redirect(w, r, "/", http.StatusFound)
		return
	case "/redirect-bad":
		target := fmt.Sprintf("https://localhost:%d/", f.ports["wrong-host"])
		http.Redirect(w, r, target, http.StatusFound)
		return
	case "/truncate":
		// Close TCP without a TLS close_notify to exercise truncation detection.
		conn, _, err := w.(http.Hijacker).Hijack()
		check(err)
		_ = conn.(*tls.Conn).NetConn().Close()
		return
	case "/echo":
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "could not read request body", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
		return
	case "/large", "/10m", "/10m-16k", "/1k", "/16k", "/100k", "/1m":
		// Force distinct TLS records even on Go versions with larger buffers.
		size, total := 4096, 64<<10
		switch r.URL.Path {
		case "/1k":
			size, total = 1024, 1024
		case "/16k":
			total = 16 << 10
		case "/100k":
			total = 100 << 10
		case "/1m":
			total = 1 << 20
		case "/10m":
			total = 10 << 20
		case "/10m-16k":
			size, total = 16384, 10<<20
		}
		block := make([]byte, size)
		for i := range block {
			block[i] = byte(i)
		}
		w.Header().Set("Content-Length", strconv.Itoa(total))
		for sent := 0; sent < total; sent += size {
			if _, err := w.Write(block); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		return
	case "/slow":
		select {
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
		}
	case "/", "/ip":
	default:
		http.NotFound(w, r)
		return
	}
	fmt.Fprintf(w, "TLSv1.3 %s %d\n", r.TLS.ServerName, r.Context().Value(connectionID{}))
}

func (f *fixture) serve(name string, listener net.Listener, cert tls.Certificate) {
	config := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		NextProtos:       []string{"http/1.1"},
	}
	switch name {
	case "tls12":
		config.MinVersion = tls.VersionTLS12
		config.MaxVersion = tls.VersionTLS12
	case "other-alpn":
		config.NextProtos = []string{"other"}
	case "retry-p256":
		config.CurvePreferences = []tls.CurveID{tls.CurveP256}
	case "retry-p384":
		config.CurvePreferences = []tls.CurveID{tls.CurveP384}
	case "optional-cert":
		config.ClientAuth = tls.RequestClientCert
	}
	server := &http.Server{
		Handler:           f,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       30 * time.Second,
		// Negative tests intentionally abort several handshakes.
		ErrorLog: log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, connectionID{}, atomic.AddUint64(&f.connections, 1))
		},
	}
	check(server.Serve(tls.NewListener(listener, config)))
}

// Accept a CONNECT for the fixture's valid listener only. Never allow the
// request to select a network destination.
func (f *fixture) tunnel(w http.ResponseWriter, r *http.Request) {
	port := strconv.Itoa(f.ports["valid"])
	if r.Method != http.MethodConnect || r.Host != "localhost:"+port {
		http.Error(w, "unexpected CONNECT target", http.StatusForbidden)
		return
	}
	peer, err := net.DialTimeout("tcp4", "127.0.0.1:"+port, time.Second)
	if err != nil {
		http.Error(w, "fixture unavailable", http.StatusBadGateway)
		return
	}
	defer peer.Close()
	client, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	go func() {
		_, _ = io.Copy(peer, rw.Reader)
		_ = peer.Close()
	}()
	_, _ = io.Copy(client, peer)
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: server <path-to-ca.pem>")
	}
	certs := certificates(os.Args[1])
	f := &fixture{ports: make(map[string]int)}
	listeners := make(map[string]net.Listener)
	for name := range certs {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		check(err)
		listeners[name] = listener
		f.ports[name] = listener.Addr().(*net.TCPAddr).Port
	}
	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	f.ports["proxy"] = proxy.Addr().(*net.TCPAddr).Port
	server := &http.Server{Handler: http.HandlerFunc(f.tunnel), ReadHeaderTimeout: 10 * time.Second}
	go func() { check(server.Serve(proxy)) }()
	for name, listener := range listeners {
		go f.serve(name, listener, certs[name])
	}
	check(json.NewEncoder(os.Stdout).Encode(f.ports))
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		if scanner.Text() == "quit" {
			return
		}
		fmt.Println(atomic.LoadUint64(&f.requests))
	}
	check(scanner.Err())
}
