// Run "go run t/x509/generate.go" from the checkout to replace the fixtures.
// Only public certificates and signatures are saved. The Perl tests use a
// fixed verification time and need neither Go nor any signing keys.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"log"
	"math/big"
	"net"
	"os"
	"strconv"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func subnet(s string) *net.IPNet {
	_, block, err := net.ParseCIDR(s)
	return must(block, err)
}

func main() {
	data := make(map[string][]byte)
	serial := int64(0)
	issue := func(name string, cert, parent x509.Certificate, key, signer crypto.Signer) *x509.Certificate {
		serial++
		cert.SerialNumber = big.NewInt(serial)
		data[name] = must(x509.CreateCertificate(rand.Reader, &cert, &parent, key.Public(), signer))
		return must(x509.ParseCertificate(data[name]))
	}
	rootKey := must(rsa.GenerateKey(rand.Reader, 2048))
	issuerKey := must(rsa.GenerateKey(rand.Reader, 2048))
	leafKey := must(rsa.GenerateKey(rand.Reader, 2048))
	root := x509.Certificate{
		Subject:                     pkix.Name{CommonName: "Test root"},
		NotBefore:                   time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:                    time.Date(2051, 1, 1, 0, 0, 0, 0, time.UTC),
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  1,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"example.test"},
		ExcludedDNSDomains:          []string{"bad.example.test"},
		PermittedIPRanges:           []*net.IPNet{subnet("192.0.2.0/24"), subnet("2001:db8::/32")},
		ExcludedIPRanges:            []*net.IPNet{subnet("192.0.2.128/25")},
	}
	anchor := issue("root", root, root, rootKey, rootKey)
	alternate := root
	alternate.MaxPathLen = 0
	alternate.MaxPathLenZero = true
	issue("pathlen0", alternate, alternate, rootKey, rootKey)

	issuer := x509.Certificate{
		Subject:                     pkix.Name{CommonName: "Test issuer"},
		NotBefore:                   root.NotBefore,
		NotAfter:                    root.NotAfter,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign,
		SignatureAlgorithm:          x509.SHA384WithRSA,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{".example.test"},
	}
	ca := issue("issuer", issuer, *anchor, issuerKey, rootKey)
	bad := issuer
	bad.KeyUsage = x509.KeyUsageDigitalSignature
	issue("no-cert-sign", bad, *anchor, issuerKey, rootKey)
	bad.IsCA = false
	bad.MaxPathLenZero = false
	bad.PermittedDNSDomains = nil
	issue("not-ca", bad, *anchor, issuerKey, rootKey)
	bad = issuer
	bad.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	issue("issuer-eku", bad, *anchor, issuerKey, rootKey)
	bad = issuer
	bad.ExcludedDNSDomains = []string{"one.svc.example.test"}
	issue("wildcard-exclusion", bad, *anchor, issuerKey, rootKey)
	bad = issuer
	bad.NotAfter = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	issue("expired-issuer", bad, *anchor, issuerKey, rootKey)

	leaf := x509.Certificate{
		Subject:     pkix.Name{CommonName: "cn-only.example.test"},
		NotBefore:   time.Date(2024, 2, 29, 0, 0, 0, 0, time.UTC),
		NotAfter:    time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"api.example.test", "*.svc.example.test"},
		IPAddresses: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")},
	}
	server := issue("leaf", leaf, *ca, leafKey, issuerKey)
	data["spki-leaf"] = server.RawSubjectPublicKeyInfo
	data["spki-issuer"] = ca.RawSubjectPublicKeyInfo
	data["spki-root"] = anchor.RawSubjectPublicKeyInfo

	// Check each positive path independently of the Perl verifier.
	verify := func(cert, intermediate, root *x509.Certificate) {
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(root)
		if intermediate != nil {
			inter.AddCert(intermediate)
		}
		must(cert.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: inter,
			DNSName:       leaf.DNSNames[0],
			CurrentTime:   leaf.NotBefore,
		}))
	}
	verify(server, ca, anchor)
	for _, name := range []string{"bad.example.test", "other.test", "example.test"} {
		bad = leaf
		bad.DNSNames = []string{leaf.DNSNames[0], name}
		issue(name, bad, *ca, leafKey, issuerKey)
	}
	for _, name := range []string{"192.0.2.128", "192.0.3.1", "2001:db9::1"} {
		bad = leaf
		bad.IPAddresses = []net.IP{net.ParseIP(name)}
		issue(name, bad, *ca, leafKey, issuerKey)
	}
	bad = leaf
	bad.KeyUsage = x509.KeyUsageKeyEncipherment
	issue("no-sign", bad, *ca, leafKey, issuerKey)
	bad = leaf
	bad.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	issue("leaf-eku", bad, *ca, leafKey, issuerKey)
	bad = leaf
	bad.ExtraExtensions = []pkix.Extension{{Id: []int{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
	issue("unknown", bad, *ca, leafKey, issuerKey)
	for _, variant := range []struct {
		name      string
		algorithm x509.SignatureAlgorithm
	}{
		{"pss256", x509.SHA256WithRSAPSS},
		{"pss384", x509.SHA384WithRSAPSS},
		{"pss512", x509.SHA512WithRSAPSS},
		{"pkcs512", x509.SHA512WithRSA},
	} {
		cert := leaf
		cert.SignatureAlgorithm = variant.algorithm
		verify(issue(variant.name, cert, *ca, leafKey, issuerKey), ca, anchor)
	}

	// The EC and RSA issuers share a subject name. The verifier has to
	// select the issuer that actually signed the leaf certificate.
	ecRootKey := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	ecIssuerKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	p256 := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	p384 := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	root.Subject.CommonName = "Test EC root"
	ecRoot := issue("ec-root", root, root, ecRootKey, ecRootKey)
	issuer.SignatureAlgorithm = x509.ECDSAWithSHA384
	ecIssuer := issue("ec-issuer", issuer, *ecRoot, ecIssuerKey, ecRootKey)
	verify(issue("p256", leaf, *ecIssuer, p256, ecIssuerKey), ecIssuer, ecRoot)
	verify(issue("p384", leaf, *ca, p384, issuerKey), ca, anchor)
	leaf.SignatureAlgorithm = x509.ECDSAWithSHA384
	verify(issue("rsa-by-p256", leaf, *ecIssuer, leafKey, ecIssuerKey), ecIssuer, ecRoot)
	leaf.SignatureAlgorithm = x509.ECDSAWithSHA256
	verify(issue("rsa-by-p384", leaf, *ecRoot, leafKey, ecRootKey), nil, ecRoot)

	message := []byte("CertificateVerify\x00test")
	h256, h384, h512 := sha256.Sum256(message), sha512.Sum384(message), sha512.Sum512(message)
	data["sig-p256"] = must(ecdsa.SignASN1(rand.Reader, p256, h256[:]))
	data["sig-p384"] = must(ecdsa.SignASN1(rand.Reader, p384, h384[:]))
	for _, digest := range []struct {
		hash  crypto.Hash
		bytes []byte
	}{
		{crypto.SHA256, h256[:]},
		{crypto.SHA384, h384[:]},
		{crypto.SHA512, h512[:]},
	} {
		for delta := -1; delta <= 1; delta++ {
			salt := digest.hash.Size() + delta
			opts := &rsa.PSSOptions{SaltLength: salt}
			data["salt"+strconv.Itoa(salt)] = must(rsa.SignPSS(rand.Reader, leafKey, digest.hash, digest.bytes, opts))
		}
	}
	// PSS can use one byte less than the signature. Exercise both sides
	// of a 27-bit limb boundary and the largest supported public key.
	for _, bits := range []int{2049, 2052, 2053, 4096} {
		key := must(rsa.GenerateKey(rand.Reader, bits))
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
		data["rsa-key-"+strconv.Itoa(bits)] = x509.MarshalPKCS1PublicKey(&key.PublicKey)
		data["rsa-sig-"+strconv.Itoa(bits)] = must(rsa.SignPSS(rand.Reader, key, crypto.SHA256, h256[:], opts))
	}
	buf := must(json.MarshalIndent(data, "", "  "))
	if err := os.WriteFile("t/x509/fixtures.json", append(buf, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}
