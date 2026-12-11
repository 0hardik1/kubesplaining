package cryptoinfo

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/cryptoinfo/cryptotest"
	"github.com/0hardik1/kubesplaining/internal/models"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

// The fixtures are certificates made with OpenSSL 3.5. The pinned Go toolchain
// parses them but cannot name the algorithm, which is the case the OID table
// exists for.
func TestCertificatesFromPEM_PostQuantum(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file string
		want string
	}{
		{"mldsa44.crt", "ML-DSA-44"},
		{"mldsa65.crt", "ML-DSA-65"},
		{"mldsa87.crt", "ML-DSA-87"},
		{"slh-dsa-sha2-128s.crt", "SLH-DSA-SHA2-128s"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()
			summaries, failed := CertificatesFromPEM(readFixture(t, tc.file))
			if failed != 0 || len(summaries) != 1 {
				t.Fatalf("got %d summaries and %d failures, want 1 and 0", len(summaries), failed)
			}
			got := summaries[0]
			if got.Key.Algorithm != tc.want {
				t.Errorf("key algorithm = %q, want %q", got.Key.Algorithm, tc.want)
			}
			if got.SignatureAlgorithm != tc.want {
				t.Errorf("signature algorithm = %q, want %q", got.SignatureAlgorithm, tc.want)
			}
			if got.Key.Label() != tc.want {
				t.Errorf("label = %q, want %q", got.Key.Label(), tc.want)
			}
			if len(got.Fingerprint) != 64 || got.NotAfter == "" || !got.SelfSigned {
				t.Errorf("summary is incomplete: %+v", got)
			}
		})
	}
}

func TestCertificatesFromPEM_Classical(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind      string
		label     string
		signature string
	}{
		{cryptotest.RSA2048, "RSA-2048", "SHA256-RSA"},
		{cryptotest.RSA3072, "RSA-3072", "SHA256-RSA"},
		{cryptotest.P256, "ECDSA P-256", "ECDSA-SHA256"},
		{cryptotest.P384, "ECDSA P-384", "ECDSA-SHA384"},
		{cryptotest.Ed25519, "Ed25519", "Ed25519"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			t.Parallel()
			summaries, failed := CertificatesFromPEM(cryptotest.CertPEM(t, tc.kind, "ca-"+tc.kind, true))
			if failed != 0 || len(summaries) != 1 {
				t.Fatalf("got %d summaries and %d failures, want 1 and 0", len(summaries), failed)
			}
			got := summaries[0]
			if got.Key.Label() != tc.label {
				t.Errorf("label = %q, want %q", got.Key.Label(), tc.label)
			}
			if got.SignatureAlgorithm != tc.signature {
				t.Errorf("signature algorithm = %q, want %q", got.SignatureAlgorithm, tc.signature)
			}
			if !got.IsCA {
				t.Error("IsCA = false, want true")
			}
			if got.NotAfter != "2036-01-01T00:00:00Z" {
				t.Errorf("NotAfter = %q", got.NotAfter)
			}
		})
	}
}

func TestCertificatesFromPEM_SkipsOtherBlocksAndCountsFailures(t *testing.T) {
	t.Parallel()
	bundle := append([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), cryptotest.CertPEM(t, cryptotest.P256, "one", true)...)
	bundle = append(bundle, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")...)
	bundle = append(bundle, cryptotest.CertPEM(t, cryptotest.P384, "two", true)...)

	summaries, failed := CertificatesFromPEM(bundle)
	if len(summaries) != 2 {
		t.Fatalf("got %d summaries, want 2", len(summaries))
	}
	if failed != 1 {
		t.Errorf("failed = %d, want 1 (the corrupt CERTIFICATE block)", failed)
	}
	if summaries[0].Key.Curve != "P-256" || summaries[1].Key.Curve != "P-384" {
		t.Errorf("order not kept: %+v", summaries)
	}

	if got, _ := CertificatesFromPEM(cryptotest.CertDER(t, cryptotest.P256, "der", false)); len(got) != 1 {
		t.Errorf("bare DER: got %d summaries, want 1", len(got))
	}
	if got, failed := CertificatesFromPEM([]byte("not a certificate")); len(got) != 0 || failed != 0 {
		t.Errorf("plain text: got %d summaries and %d failures, want none", len(got), failed)
	}
}

// A bare DER certificate must be read whatever its last byte is. The last
// byte is a byte of the signature, so about one certificate in forty ends in a
// byte that is also a whitespace character. The test makes certificates until
// it has one of those, because an ECDSA signature is different each time.
func TestCertificatesFromPEM_BareDERThatEndsInWhitespaceByte(t *testing.T) {
	t.Parallel()
	const tries = 5000
	var der []byte
	for range tries {
		candidate := cryptotest.CertDER(t, cryptotest.P256, "der", false)
		if bytes.IndexByte([]byte(" \t\r\n\v\f"), candidate[len(candidate)-1]) >= 0 {
			der = candidate
			break
		}
	}
	if der == nil {
		t.Fatalf("no certificate in %d tries ended in a whitespace byte", tries)
	}

	cases := map[string][]byte{
		"as it is":                der,
		"newline after it":        append(append([]byte{}, der...), '\n'),
		"whitespace on each side": append(append([]byte(" \r\n\t"), der...), []byte("\r\n \n")...),
	}
	for name, data := range cases {
		got, failed := CertificatesFromPEM(data)
		if len(got) != 1 || failed != 0 {
			t.Errorf("%s: got %d summaries and %d failures, want 1 and 0", name, len(got), failed)
			continue
		}
		if got[0].Key.Curve != "P-256" {
			t.Errorf("%s: curve = %q, want P-256", name, got[0].Key.Curve)
		}
	}

	// Data after the certificate that is not whitespace means the input is not
	// one certificate, so nothing is returned.
	if got, _ := CertificatesFromPEM(append(append([]byte{}, der...), 'x')); len(got) != 0 {
		t.Errorf("other data after the certificate: got %d summaries, want 0", len(got))
	}
}

func TestBareDER(t *testing.T) {
	t.Parallel()
	// SEQUENCE { INTEGER 0x20 }: a complete element whose last byte is a space.
	element := []byte{0x30, 0x03, 0x02, 0x01, 0x20}
	cases := []struct {
		name string
		data []byte
		want []byte
	}{
		{"the element only", element, element},
		{"newline after it", append(append([]byte{}, element...), '\n'), element},
		{"whitespace before it", append([]byte("\n \t"), element...), element},
		{"a second element after it", append(append([]byte{}, element...), element...), nil},
		{"text after it", append(append([]byte{}, element...), 'x'), nil},
		{"cut short", element[:4], nil},
		{"plain text", []byte("not a certificate"), nil},
		{"whitespace only", []byte(" \n\t"), nil},
		{"empty", nil, nil},
	}
	for _, tc := range cases {
		if got := bareDER(tc.data); !bytes.Equal(got, tc.want) {
			t.Errorf("%s: got % x, want % x", tc.name, got, tc.want)
		}
	}
}

func TestRequestKeyFromPEM(t *testing.T) {
	t.Parallel()
	if got := RequestKeyFromPEM(cryptotest.CSRPEM(t, cryptotest.P256, "node")); got == nil || got.Label() != "ECDSA P-256" {
		t.Errorf("P-256 request: got %+v", got)
	}
	if got := RequestKeyFromPEM(cryptotest.CSRPEM(t, cryptotest.RSA2048, "user")); got == nil || got.Label() != "RSA-2048" {
		t.Errorf("RSA request: got %+v", got)
	}
	if got := RequestKeyFromPEM(readFixture(t, "mldsa65.csr")); got == nil || got.Algorithm != "ML-DSA-65" {
		t.Errorf("ML-DSA request: got %+v", got)
	}
	if got := RequestKeyFromPEM([]byte("garbage")); got != nil {
		t.Errorf("garbage: got %+v, want nil", got)
	}
}

func TestParseJWKS(t *testing.T) {
	t.Parallel()
	modulus := base64.RawURLEncoding.EncodeToString(cryptotest.RSAModulus(t, cryptotest.RSA2048).Bytes())
	doc := fmt.Sprintf(`{"keys":[
		{"kty":"RSA","alg":"RS256","use":"sig","kid":"a","n":%q,"e":"AQAB"},
		{"kty":"EC","alg":"ES384","use":"sig","kid":"b","crv":"P-384","x":"AA","y":"AA"},
		{"kty":"OKP","alg":"EdDSA","kid":"c","crv":"Ed25519","x":"AA"},
		{"kty":"AKP","alg":"ML-DSA-65","kid":"d","pub":"AA"},
		{"kty":"oct","kid":"e"}
	]}`, modulus)

	keys, err := ParseJWKS([]byte(doc))
	if err != nil {
		t.Fatalf("ParseJWKS: %v", err)
	}
	want := []string{"RSA-2048", "ECDSA P-384", "Ed25519", "ML-DSA-65", "Unknown"}
	if len(keys) != len(want) {
		t.Fatalf("got %d keys, want %d", len(keys), len(want))
	}
	for i, label := range want {
		if keys[i].Key.Label() != label {
			t.Errorf("key %d label = %q, want %q", i, keys[i].Key.Label(), label)
		}
	}
	if keys[0].Algorithm != "RS256" || keys[0].KeyID != "a" || keys[0].Use != "sig" {
		t.Errorf("first key metadata wrong: %+v", keys[0])
	}

	if _, err := ParseJWKS([]byte("{")); err == nil {
		t.Error("expected an error for malformed JSON")
	}
}

func TestIndexMergesDuplicates(t *testing.T) {
	t.Parallel()
	ca := cryptotest.CertPEM(t, cryptotest.P256, "shared-ca", true)
	other := cryptotest.CertPEM(t, cryptotest.P384, "other-ca", true)

	index := NewIndex()
	for _, ns := range []string{"b", "a", "a"} {
		index.AddPEM(ca, models.CertificateSource{Kind: "ConfigMap", Namespace: ns, Name: "kube-root-ca.crt", Field: "ca.crt", Role: models.CertRoleTrustAnchor}, false)
	}
	// leafOnly keeps the first certificate of a chain.
	index.AddPEM(append(append([]byte{}, other...), ca...), models.CertificateSource{Kind: "Secret", Namespace: "a", Name: "tls", Field: "tls.crt", Role: models.CertRoleLeaf}, true)

	list := index.List()
	if len(list) != 2 {
		t.Fatalf("got %d certificates, want 2", len(list))
	}
	var shared models.CertificateSummary
	for _, entry := range list {
		if entry.Key.Curve == "P-256" {
			shared = entry
		}
	}
	if len(shared.Sources) != 2 {
		t.Fatalf("shared CA has %d sources, want 2 (duplicates merged, the chain entry skipped): %+v", len(shared.Sources), shared.Sources)
	}
	if shared.Sources[0].Namespace != "a" || shared.Sources[1].Namespace != "b" {
		t.Errorf("sources not sorted: %+v", shared.Sources)
	}
	if list[0].Fingerprint > list[1].Fingerprint {
		t.Error("list not sorted by fingerprint")
	}
}

func TestGroupName(t *testing.T) {
	t.Parallel()
	for id, want := range map[tls.CurveID]string{
		0:                      "",
		tls.CurveP256:          "P-256",
		tls.CurveP384:          "P-384",
		tls.X25519:             "X25519",
		tls.X25519MLKEM768:     "X25519MLKEM768",
		tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	} {
		if got := GroupName(id); got != want {
			t.Errorf("GroupName(%d) = %q, want %q", id, got, want)
		}
	}
}
