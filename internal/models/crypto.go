package models

import (
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// CryptoSnapshot holds what the collector observed about the public-key
// cryptography of a cluster. The pqc analyzer reads it to find algorithms that
// a quantum computer can break.
//
// Every field is a derived summary. The collector keeps algorithm names, key
// sizes, validity dates and a SHA-256 fingerprint. It never keeps certificate
// bytes, key material or certificate subjects.
type CryptoSnapshot struct {
	// APIServerTLS is the result of one TLS handshake between the scanner and
	// the API endpoint. Nil means the collector did not make the handshake (a
	// manifest scan, an old snapshot, or a probe that failed).
	APIServerTLS *TLSObservation `json:"api_server_tls,omitempty"`
	// ServiceAccountKeys are the public keys that the API server publishes at
	// /openid/v1/jwks. Every ServiceAccount token is checked against them, so
	// they are the trust root of pod identity (IRSA, Workload Identity).
	ServiceAccountKeys []TokenSigningKey `json:"service_account_keys,omitempty"`
	// ServiceAccountKeysObserved is true when the JWKS request succeeded, so an
	// empty ServiceAccountKeys list can be told apart from "not collected".
	ServiceAccountKeysObserved bool `json:"service_account_keys_observed,omitempty"`
	// Certificates are summaries of public certificates found in cluster
	// objects: trust-bundle ConfigMaps, APIService CA bundles and, when the
	// operator opts in, TLS Secrets. One entry per unique certificate.
	Certificates []CertificateSummary `json:"certificates,omitempty"`
	// TLSSecretsInspected is true when the operator opted in to reading the
	// public certificate (never the key) of kubernetes.io/tls Secrets.
	TLSSecretsInspected bool `json:"tls_secrets_inspected,omitempty"`
}

// IsZero lets `json:",omitzero"` drop an empty CryptoSnapshot from a snapshot
// file, so a manifest scan writes the same JSON as before this type existed.
func (c CryptoSnapshot) IsZero() bool {
	return c.APIServerTLS == nil &&
		len(c.ServiceAccountKeys) == 0 &&
		!c.ServiceAccountKeysObserved &&
		len(c.Certificates) == 0 &&
		!c.TLSSecretsInspected
}

// KeyInfo names a public-key algorithm and its strength.
type KeyInfo struct {
	// Algorithm is the algorithm name: "RSA", "ECDSA", "Ed25519", "DSA",
	// "ML-DSA-65", "SLH-DSA-SHA2-128s", "ML-KEM-768", or "Unknown".
	Algorithm string `json:"algorithm"`
	// Bits is the RSA or DSA modulus size. Zero for other algorithms.
	Bits int `json:"bits,omitempty"`
	// Curve is the named elliptic curve ("P-256", "P-384"). Empty for other
	// algorithms.
	Curve string `json:"curve,omitempty"`
	// OID is the algorithm object identifier. It is set only when Algorithm is
	// "Unknown", so a reader can look the algorithm up.
	OID string `json:"oid,omitempty"`
}

// Label renders the key as one short string: "RSA-2048", "ECDSA P-256",
// "ML-DSA-65". Findings and the report use it as the display name and as the
// grouping key.
func (k KeyInfo) Label() string {
	switch {
	case k.Algorithm == "":
		return "Unknown"
	case k.Algorithm == "Unknown" && k.OID != "":
		return "Unknown (OID " + k.OID + ")"
	case k.Bits > 0:
		return k.Algorithm + "-" + strconv.Itoa(k.Bits)
	case k.Curve != "":
		return k.Algorithm + " " + k.Curve
	default:
		return k.Algorithm
	}
}

// Certificate source roles. A trust anchor is a certificate that a client
// accepts as an issuer. A leaf is a certificate that a server or client
// presents to prove its identity.
const (
	CertRoleTrustAnchor = "trust-anchor"
	CertRoleLeaf        = "leaf"
)

// CertificateSummary describes one X.509 certificate without its bytes.
type CertificateSummary struct {
	// Fingerprint is the hex SHA-256 of the DER encoding. It identifies the
	// certificate so the same CA found in many places is counted once.
	Fingerprint string `json:"fingerprint"`
	// Key is the public key of the certificate.
	Key KeyInfo `json:"key"`
	// SignatureAlgorithm is the algorithm the issuer signed with, for example
	// "SHA256-RSA", "ECDSA-SHA384" or "ML-DSA-65".
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
	// NotBefore and NotAfter are the validity dates in RFC 3339 form.
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	// IsCA is the basic-constraints CA flag.
	IsCA bool `json:"is_ca,omitempty"`
	// SelfSigned is true when issuer and subject are the same name.
	SelfSigned bool `json:"self_signed,omitempty"`
	// Sources lists each place the certificate was found.
	Sources []CertificateSource `json:"sources,omitempty"`
}

// CertificateSource is one place a certificate was found.
type CertificateSource struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// Field is the object field or data key: "ca.crt", "tls.crt",
	// "spec.caBundle", "webhooks[0].clientConfig.caBundle".
	Field string `json:"field,omitempty"`
	// Role is CertRoleTrustAnchor or CertRoleLeaf.
	Role string `json:"role,omitempty"`
}

// Label renders the source as "Kind/namespace/name (field)".
func (s CertificateSource) Label() string {
	var b strings.Builder
	b.WriteString(s.Kind)
	b.WriteString("/")
	if s.Namespace != "" {
		b.WriteString(s.Namespace)
		b.WriteString("/")
	}
	b.WriteString(s.Name)
	if s.Field != "" {
		b.WriteString(" (")
		b.WriteString(s.Field)
		b.WriteString(")")
	}
	return b.String()
}

// TLSObservation records one TLS handshake with the API endpoint. It is the
// only observed (not inferred) signal for key exchange: it shows what the
// endpoint negotiated with a client that offered post-quantum hybrid groups.
type TLSObservation struct {
	// Version is the negotiated protocol version, for example "TLS 1.3".
	Version string `json:"version"`
	// CipherSuite is the negotiated cipher suite name.
	CipherSuite string `json:"cipher_suite,omitempty"`
	// KeyExchangeGroup is the negotiated key-exchange group, for example
	// "X25519MLKEM768" (hybrid post-quantum) or "X25519" (classical). Empty
	// when the TLS library did not report it.
	KeyExchangeGroup string `json:"key_exchange_group,omitempty"`
	// OfferedGroups are the groups the scanner offered, in preference order.
	OfferedGroups []string `json:"offered_groups,omitempty"`
	// Chain is the certificate chain of the endpoint, leaf first. When
	// ChainVerified is true it ends at the trusted root.
	Chain []CertificateSummary `json:"chain,omitempty"`
	// ChainVerified is true when the scanner verified the chain against its
	// trust roots. False under --insecure-skip-tls-verify.
	ChainVerified bool `json:"chain_verified,omitempty"`
	// MLKEM1024Probed is true when the collector made a second handshake that
	// offered only the SecP384r1MLKEM1024 group. The first handshake cannot
	// show whether the endpoint supports ML-KEM-1024: a Go server picks
	// X25519MLKEM768 whenever the client offers it, whatever the client order.
	MLKEM1024Probed bool `json:"mlkem1024_probed,omitempty"`
	// MLKEM1024Group is the group the second handshake negotiated
	// ("SecP384r1MLKEM1024"). Empty means the endpoint refused the handshake:
	// it has no ML-KEM-1024 group.
	MLKEM1024Group string `json:"mlkem1024_group,omitempty"`
}

// TokenSigningKey is one public key from the ServiceAccount issuer JWKS.
type TokenSigningKey struct {
	// KeyID is the JWK "kid".
	KeyID string `json:"key_id,omitempty"`
	// Algorithm is the JWS "alg" value, for example "RS256" or "ES384".
	Algorithm string `json:"algorithm,omitempty"`
	// Key is the public key type and strength.
	Key KeyInfo `json:"key"`
	// Use is the JWK "use" value, normally "sig".
	Use string `json:"use,omitempty"`
}

// CertManagerCertificate is the subset of a cert-manager.io/v1 Certificate
// that the pqc analyzer reads. The Certificate resource is a request: it tells
// cert-manager which key algorithm to generate and which issuer signs it. It
// holds no key material, so it shows the algorithm of a TLS Secret without
// reading the Secret.
type CertManagerCertificate struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	SecretName string `json:"secret_name,omitempty"`
	// IssuerName, IssuerKind and IssuerGroup are spec.issuerRef. IssuerKind is
	// "Issuer" (namespaced) or "ClusterIssuer"; empty means "Issuer".
	IssuerName  string `json:"issuer_name,omitempty"`
	IssuerKind  string `json:"issuer_kind,omitempty"`
	IssuerGroup string `json:"issuer_group,omitempty"`
	// KeyAlgorithm is spec.privateKey.algorithm as written. Empty means the
	// cert-manager default, which is RSA.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	// KeySize is spec.privateKey.size. Zero means the default for the algorithm.
	KeySize int `json:"key_size,omitempty"`
	// IsCA is spec.isCA: the certificate can sign other certificates.
	IsCA bool `json:"is_ca,omitempty"`
	// Duration is spec.duration as written, for example "2160h".
	Duration string `json:"duration,omitempty"`
	// NotAfter is status.notAfter, when cert-manager has issued the certificate.
	NotAfter string `json:"not_after,omitempty"`
}

// CertManagerCertificateFromObject reduces an unstructured cert-manager.io
// Certificate (from the dynamic client or a decoded manifest) to the fields
// the analyzers use.
func CertManagerCertificateFromObject(raw map[string]any) CertManagerCertificate {
	obj := unstructured.Unstructured{Object: raw}
	cert := CertManagerCertificate{
		Name:      obj.GetName(),
		Namespace: obj.GetNamespace(),
	}
	cert.SecretName, _, _ = unstructured.NestedString(raw, "spec", "secretName")
	cert.IssuerName, _, _ = unstructured.NestedString(raw, "spec", "issuerRef", "name")
	cert.IssuerKind, _, _ = unstructured.NestedString(raw, "spec", "issuerRef", "kind")
	cert.IssuerGroup, _, _ = unstructured.NestedString(raw, "spec", "issuerRef", "group")
	cert.KeyAlgorithm, _, _ = unstructured.NestedString(raw, "spec", "privateKey", "algorithm")
	cert.KeySize = nestedInt(raw, "spec", "privateKey", "size")
	cert.IsCA, _, _ = unstructured.NestedBool(raw, "spec", "isCA")
	cert.Duration, _, _ = unstructured.NestedString(raw, "spec", "duration")
	cert.NotAfter, _, _ = unstructured.NestedString(raw, "status", "notAfter")
	return cert
}

// IsCertManagerCertificate reports whether a decoded object is a cert-manager
// Certificate. The kind name "Certificate" is not unique across API groups, so
// the API group is checked too.
func IsCertManagerCertificate(raw map[string]any) bool {
	obj := unstructured.Unstructured{Object: raw}
	return obj.GetKind() == "Certificate" && strings.HasPrefix(obj.GetAPIVersion(), "cert-manager.io/")
}

// nestedInt reads a number that a JSON decoder returned as int64 and a YAML
// decoder returned as float64.
func nestedInt(raw map[string]any, fields ...string) int {
	value, found, err := unstructured.NestedFieldNoCopy(raw, fields...)
	if !found || err != nil {
		return 0
	}
	switch typed := value.(type) {
	case int64:
		return int(typed)
	case int:
		return typed
	case int32:
		return int(typed)
	case float64:
		return int(typed)
	default:
		return 0
	}
}
