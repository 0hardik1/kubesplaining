// Package cryptoinfo names the public-key algorithms in certificates, signing
// requests and JSON Web Keys. The collector uses it to turn certificate bytes
// into a derived summary (algorithm, key size, validity dates, fingerprint),
// and the pqc analyzer uses it for certificates that are already in the
// snapshot (webhook CA bundles).
//
// The package reads algorithm object identifiers (OIDs) from the raw ASN.1
// fields and does not rely on crypto/x509 to name them. This matters for the
// post-quantum algorithms. A Go toolchain older than 1.27 parses an ML-DSA or
// SLH-DSA certificate without error but reports its algorithm as unknown. A
// scanner that trusted that answer would flag the clusters that already
// migrated.
package cryptoinfo

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0hardik1/kubesplaining/internal/models"
)

// Public-key algorithm OIDs. The post-quantum values come from the NIST
// Computer Security Objects Register and were checked against OpenSSL 3.5
// output for every parameter set.
var keyAlgorithmNames = map[string]string{
	"1.2.840.113549.1.1.1":  "RSA",
	"1.2.840.113549.1.1.10": "RSA", // RSASSA-PSS key
	"1.2.840.10045.2.1":     "ECDSA",
	"1.2.840.10040.4.1":     "DSA",
	"1.3.101.110":           "X25519",
	"1.3.101.111":           "X448",
	"1.3.101.112":           "Ed25519",
	"1.3.101.113":           "Ed448",

	// FIPS 204, ML-DSA (module-lattice signatures).
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",

	// FIPS 205, SLH-DSA (stateless hash-based signatures).
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",

	// FIPS 203, ML-KEM (module-lattice key encapsulation).
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",

	// Stateful hash-based signatures (HSS/LMS, RFC 8708).
	"1.2.840.113549.1.9.16.3.17": "HSS-LMS",
}

// Named elliptic curves, by OID.
var curveNames = map[string]string{
	"1.2.840.10045.3.1.1":   "P-192",
	"1.3.132.0.33":          "P-224",
	"1.2.840.10045.3.1.7":   "P-256",
	"1.3.132.0.34":          "P-384",
	"1.3.132.0.35":          "P-521",
	"1.3.132.0.10":          "secp256k1",
	"1.3.36.3.3.2.8.1.1.7":  "brainpoolP256r1",
	"1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
	"1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

// subjectPublicKeyInfo is the X.509 SubjectPublicKeyInfo structure.
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// tbsHead reads the fields of a TBSCertificate up to the signature algorithm.
// encoding/asn1 stops after the last struct field, so the rest of the
// certificate is ignored.
type tbsHead struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
}

// DescribePublicKeyInfo names the algorithm and strength of a DER-encoded
// SubjectPublicKeyInfo. An algorithm the package does not know comes back as
// "Unknown" with its OID.
func DescribePublicKeyInfo(spkiDER []byte) models.KeyInfo {
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(spkiDER, &spki); err != nil {
		return models.KeyInfo{Algorithm: "Unknown"}
	}
	oid := spki.Algorithm.Algorithm.String()
	name, known := keyAlgorithmNames[oid]
	if !known {
		return models.KeyInfo{Algorithm: "Unknown", OID: oid}
	}

	info := models.KeyInfo{Algorithm: name}
	switch name {
	case "RSA":
		if key, err := x509.ParsePKCS1PublicKey(spki.PublicKey.RightAlign()); err == nil {
			info.Bits = key.N.BitLen()
		}
	case "ECDSA":
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err == nil {
			if curveName, ok := curveNames[curve.String()]; ok {
				info.Curve = curveName
			} else {
				info.Curve = "curve OID " + curve.String()
			}
		}
	case "DSA":
		var params struct{ P, Q, G *big.Int }
		if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &params); err == nil && params.P != nil {
			info.Bits = params.P.BitLen()
		}
	}
	return info
}

// DescribeCertificate summarizes one DER-encoded certificate. The summary has
// no Sources: the caller knows where the certificate came from.
func DescribeCertificate(der []byte) (models.CertificateSummary, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return models.CertificateSummary{}, fmt.Errorf("parse certificate: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return models.CertificateSummary{
		Fingerprint:        hex.EncodeToString(sum[:]),
		Key:                DescribePublicKeyInfo(cert.RawSubjectPublicKeyInfo),
		SignatureAlgorithm: signatureAlgorithmName(cert),
		NotBefore:          cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           cert.NotAfter.UTC().Format(time.RFC3339),
		IsCA:               cert.IsCA,
		SelfSigned:         bytes.Equal(cert.RawIssuer, cert.RawSubject),
	}, nil
}

// signatureAlgorithmName names the algorithm the issuer signed with. The OID
// table is checked first so the post-quantum names do not depend on the Go
// toolchain. The standard library name covers the classical algorithms.
func signatureAlgorithmName(cert *x509.Certificate) string {
	var head tbsHead
	oid := ""
	if _, err := asn1.Unmarshal(cert.RawTBSCertificate, &head); err == nil {
		oid = head.SignatureAlgorithm.Algorithm.String()
		// The post-quantum and EdDSA algorithms use one OID for the key and for
		// the signature, so the key table names them. RSA is left to the
		// standard library: the RSASSA-PSS OID is shared by a key type and a
		// signature type, and the library name ("SHA256-RSAPSS") says more.
		if name, ok := keyAlgorithmNames[oid]; ok && name != "RSA" {
			return name
		}
	}
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return cert.SignatureAlgorithm.String()
	}
	if oid != "" {
		return "Unknown (OID " + oid + ")"
	}
	return "Unknown"
}

// CertificatesFromPEM summarizes every CERTIFICATE block in data, in order.
// Blocks of another type (private keys, for example) are skipped and never
// parsed. The second result is the count of CERTIFICATE blocks that did not
// parse. Data that is bare DER (not PEM) is tried as a single certificate.
func CertificatesFromPEM(data []byte) ([]models.CertificateSummary, int) {
	var (
		out    []models.CertificateSummary
		failed int
		sawPEM bool
	)
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		if block.Type != "CERTIFICATE" {
			continue
		}
		summary, err := DescribeCertificate(block.Bytes)
		if err != nil {
			failed++
			continue
		}
		out = append(out, summary)
	}
	if !sawPEM {
		if der := bareDER(data); der != nil {
			if summary, err := DescribeCertificate(der); err == nil {
				out = append(out, summary)
			}
		}
	}
	return out, failed
}

// bareDER returns the one DER element in data, or nil when data is not one
// element. Whitespace before and after the element is permitted.
//
// The end of the element comes from the length in its header, and not from a
// trim of the data. The last byte of a certificate is a byte of its signature,
// and that byte can have the value of a whitespace character (0x0a or 0x20,
// for example). A trim would remove it, and the certificate would not parse.
func bareDER(data []byte) []byte {
	// The first byte of a DER element is its tag, and no tag that starts a
	// certificate is a whitespace character, so a trim on the left is safe.
	data = bytes.TrimLeft(data, " \t\r\n")
	var element asn1.RawValue
	rest, err := asn1.Unmarshal(data, &element)
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}
	return element.FullBytes
}

// certificationRequestHead reads a PKCS #10 request up to the public key. It
// is the fallback for requests that crypto/x509 refuses to parse.
type certificationRequestHead struct {
	Info struct {
		Version   int
		Subject   asn1.RawValue
		PublicKey asn1.RawValue
	}
}

// RequestKeyFromPEM returns the public-key algorithm of a PEM-encoded PKCS #10
// certificate signing request. It returns nil when the data is not a request.
// Only the key algorithm is read: the Subject of the request is not returned.
func RequestKeyFromPEM(data []byte) *models.KeyInfo {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil
	}
	if req, err := x509.ParseCertificateRequest(block.Bytes); err == nil {
		info := DescribePublicKeyInfo(req.RawSubjectPublicKeyInfo)
		return &info
	}
	var head certificationRequestHead
	if _, err := asn1.Unmarshal(block.Bytes, &head); err != nil || len(head.Info.PublicKey.FullBytes) == 0 {
		return nil
	}
	info := DescribePublicKeyInfo(head.Info.PublicKey.FullBytes)
	return &info
}

// jwkSet is the subset of a JSON Web Key Set (RFC 7517) the package reads. The
// key material fields other than the RSA modulus are not declared, so they are
// never decoded.
type jwkSet struct {
	Keys []struct {
		KeyType   string `json:"kty"`
		Algorithm string `json:"alg"`
		Use       string `json:"use"`
		KeyID     string `json:"kid"`
		Curve     string `json:"crv"`
		Modulus   string `json:"n"`
	} `json:"keys"`
}

// ParseJWKS summarizes the keys of a JSON Web Key Set, such as the document a
// Kubernetes API server serves at /openid/v1/jwks. The RSA modulus is used to
// measure the key size and is not kept.
func ParseJWKS(data []byte) ([]models.TokenSigningKey, error) {
	var set jwkSet
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}
	keys := make([]models.TokenSigningKey, 0, len(set.Keys))
	for _, jwk := range set.Keys {
		key := models.TokenSigningKey{KeyID: jwk.KeyID, Algorithm: jwk.Algorithm, Use: jwk.Use}
		switch jwk.KeyType {
		case "RSA":
			key.Key = models.KeyInfo{Algorithm: "RSA"}
			if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(jwk.Modulus, "=")); err == nil {
				key.Key.Bits = new(big.Int).SetBytes(raw).BitLen()
			}
		case "EC":
			key.Key = models.KeyInfo{Algorithm: "ECDSA", Curve: jwk.Curve}
		case "OKP":
			// Octet key pair (RFC 8037): the curve names the algorithm.
			key.Key = models.KeyInfo{Algorithm: jwk.Curve}
			if jwk.Curve == "" {
				key.Key.Algorithm = "Unknown"
			}
		case "AKP":
			// Algorithm key pair: the key type the JOSE ML-DSA registration uses.
			// The "alg" value names the parameter set ("ML-DSA-65").
			key.Key = models.KeyInfo{Algorithm: jwk.Algorithm}
			if jwk.Algorithm == "" {
				key.Key.Algorithm = "Unknown"
			}
		default:
			key.Key = models.KeyInfo{Algorithm: "Unknown"}
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// TLSVersionName renders a TLS protocol version as "TLS 1.3".
func TLSVersionName(version uint16) string {
	return tls.VersionName(version)
}

// GroupName renders a TLS key-exchange group by its IANA name. Go names the
// NIST curves "CurveP256"; this returns "P-256" so one name is used for a
// curve in a certificate and in a handshake. Zero (not reported) is "".
func GroupName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return id.String()
	}
}

// Index collects certificate summaries and merges duplicates. The same CA
// certificate is commonly found in many places (kube-root-ca.crt is copied to
// every namespace), so the index keeps one summary per fingerprint and a list
// of the places it was seen. It is safe for concurrent use: the collector adds
// to it from several list tasks.
type Index struct {
	mu     sync.Mutex
	byHash map[string]*models.CertificateSummary
}

// NewIndex returns an empty Index.
func NewIndex() *Index {
	return &Index{byHash: map[string]*models.CertificateSummary{}}
}

// Add records that the certificate was found at source.
func (i *Index) Add(summary models.CertificateSummary, source models.CertificateSource) {
	i.mu.Lock()
	defer i.mu.Unlock()
	entry, ok := i.byHash[summary.Fingerprint]
	if !ok {
		summary.Sources = nil
		entry = &summary
		i.byHash[summary.Fingerprint] = entry
	}
	for _, existing := range entry.Sources {
		if existing == source {
			return
		}
	}
	entry.Sources = append(entry.Sources, source)
}

// AddPEM adds the certificates in data with the given source. With leafOnly
// set, only the first certificate is added: in a TLS Secret the first block of
// tls.crt is the leaf and the others are its chain. It returns the count of
// CERTIFICATE blocks that did not parse.
func (i *Index) AddPEM(data []byte, source models.CertificateSource, leafOnly bool) int {
	summaries, failed := CertificatesFromPEM(data)
	for n, summary := range summaries {
		if leafOnly && n > 0 {
			break
		}
		i.Add(summary, source)
	}
	return failed
}

// List returns the collected summaries in a stable order: by fingerprint, with
// each source list sorted. A stable order keeps snapshot files diffable.
func (i *Index) List() []models.CertificateSummary {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]models.CertificateSummary, 0, len(i.byHash))
	for _, entry := range i.byHash {
		copyOf := *entry
		copyOf.Sources = append([]models.CertificateSource(nil), entry.Sources...)
		SortSources(copyOf.Sources)
		out = append(out, copyOf)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Fingerprint < out[b].Fingerprint })
	return out
}

// SortSources orders sources by kind, namespace, name, then field.
func SortSources(sources []models.CertificateSource) {
	sort.Slice(sources, func(a, b int) bool {
		x, y := sources[a], sources[b]
		if x.Kind != y.Kind {
			return x.Kind < y.Kind
		}
		if x.Namespace != y.Namespace {
			return x.Namespace < y.Namespace
		}
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		return x.Field < y.Field
	})
}
