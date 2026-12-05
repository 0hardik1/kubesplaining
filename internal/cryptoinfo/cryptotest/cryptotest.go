// Package cryptotest makes throwaway certificates and signing requests for
// tests. Nothing here is used outside tests.
package cryptotest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"
)

// Key kinds accepted by the helpers.
const (
	RSA2048 = "rsa2048"
	RSA3072 = "rsa3072"
	P256    = "p256"
	P384    = "p384"
	Ed25519 = "ed25519"
)

var (
	keyMu    sync.Mutex
	keyCache = map[string]crypto.Signer{}
)

// signer returns a private key of the given kind. Keys are cached for the life
// of the test binary because RSA generation is slow.
func signer(tb testing.TB, kind string) crypto.Signer {
	tb.Helper()
	keyMu.Lock()
	defer keyMu.Unlock()
	if key, ok := keyCache[kind]; ok {
		return key
	}
	var (
		key crypto.Signer
		err error
	)
	switch kind {
	case RSA2048:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case P256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case P384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case Ed25519:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		tb.Fatalf("cryptotest: unknown key kind %q", kind)
	}
	if err != nil {
		tb.Fatalf("cryptotest: generate %s key: %v", kind, err)
	}
	keyCache[kind] = key
	return key
}

// CertPEM returns a self-signed certificate of the given key kind, PEM encoded.
// name becomes the common name, so two calls with different names give two
// certificates with different fingerprints.
func CertPEM(tb testing.TB, kind, name string, isCA bool) []byte {
	tb.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: CertDER(tb, kind, name, isCA)})
}

// CertDER is CertPEM without the PEM wrapper.
func CertDER(tb testing.TB, kind, name string, isCA bool) []byte {
	tb.Helper()
	key := signer(tb, kind)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	if isCA {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		tb.Fatalf("cryptotest: create %s certificate: %v", kind, err)
	}
	return der
}

// CSRPEM returns a PKCS #10 certificate signing request of the given key kind.
func CSRPEM(tb testing.TB, kind, name string) []byte {
	tb.Helper()
	key := signer(tb, kind)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		tb.Fatalf("cryptotest: create %s request: %v", kind, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// RSAModulus returns the public modulus of the cached key of the given RSA
// kind, for tests that build a JSON Web Key.
func RSAModulus(tb testing.TB, kind string) *big.Int {
	tb.Helper()
	key, ok := signer(tb, kind).(*rsa.PrivateKey)
	if !ok {
		tb.Fatalf("cryptotest: %s is not an RSA key kind", kind)
	}
	return key.N
}
