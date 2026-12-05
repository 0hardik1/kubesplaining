package pqc

import (
	"testing"

	"github.com/0hardik1/kubesplaining/internal/models"
)

func TestParseProfile(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]Profile{"": ProfileNIST, "nist": ProfileNIST, "NIST": ProfileNIST, "cnsa2": ProfileCNSA2, "CNSA-2.0": ProfileCNSA2} {
		if got, ok := ParseProfile(input); !ok || got != want {
			t.Errorf("ParseProfile(%q) = %q, %v; want %q", input, got, ok, want)
		}
	}
	if _, ok := ParseProfile("fips"); ok {
		t.Error("ParseProfile accepted an unknown profile")
	}
}

func TestAssessKey(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		key       models.KeyInfo
		wantNIST  Class
		wantCNSA2 Class
	}{
		{models.KeyInfo{Algorithm: "RSA", Bits: 2048}, ClassVulnerable, ClassVulnerable},
		{models.KeyInfo{Algorithm: "RSA", Bits: 3071}, ClassVulnerable, ClassVulnerable},
		{models.KeyInfo{Algorithm: "RSA", Bits: 3072}, ClassInterim, ClassInterim},
		{models.KeyInfo{Algorithm: "RSA", Bits: 4096}, ClassInterim, ClassInterim},
		{models.KeyInfo{Algorithm: "RSA"}, ClassUnknown, ClassUnknown},
		{models.KeyInfo{Algorithm: "ECDSA", Curve: "P-256"}, ClassVulnerable, ClassVulnerable},
		{models.KeyInfo{Algorithm: "ECDSA", Curve: "P-224"}, ClassVulnerable, ClassVulnerable},
		{models.KeyInfo{Algorithm: "ECDSA", Curve: "P-384"}, ClassInterim, ClassInterim},
		{models.KeyInfo{Algorithm: "ECDSA", Curve: "P-521"}, ClassInterim, ClassInterim},
		{models.KeyInfo{Algorithm: "ECDSA"}, ClassUnknown, ClassUnknown},
		{models.KeyInfo{Algorithm: "Ed25519"}, ClassVulnerable, ClassVulnerable},
		{models.KeyInfo{Algorithm: "Ed448"}, ClassVulnerable, ClassVulnerable},
		{models.KeyInfo{Algorithm: "DSA", Bits: 2048}, ClassVulnerable, ClassVulnerable},
		{models.KeyInfo{Algorithm: "ML-DSA-44"}, ClassPostQuantum, ClassBelowProfile},
		{models.KeyInfo{Algorithm: "ML-DSA-65"}, ClassPostQuantum, ClassBelowProfile},
		{models.KeyInfo{Algorithm: "ML-DSA-87"}, ClassPostQuantum, ClassPostQuantum},
		{models.KeyInfo{Algorithm: "ML-KEM-768"}, ClassPostQuantum, ClassBelowProfile},
		{models.KeyInfo{Algorithm: "ML-KEM-1024"}, ClassPostQuantum, ClassPostQuantum},
		{models.KeyInfo{Algorithm: "SLH-DSA-SHA2-128s"}, ClassPostQuantum, ClassBelowProfile},
		{models.KeyInfo{Algorithm: "HSS-LMS"}, ClassPostQuantum, ClassPostQuantum},
		{models.KeyInfo{Algorithm: "Unknown", OID: "1.2.3.4"}, ClassUnknown, ClassUnknown},
		{models.KeyInfo{}, ClassUnknown, ClassUnknown},
	} {
		if got := ProfileNIST.AssessKey(tc.key); got.Class != tc.wantNIST || got.Reason == "" {
			t.Errorf("nist %s = %s (%q), want %s", tc.key.Label(), got.Class, got.Reason, tc.wantNIST)
		}
		if got := ProfileCNSA2.AssessKey(tc.key); got.Class != tc.wantCNSA2 || got.Reason == "" {
			t.Errorf("cnsa2 %s = %s (%q), want %s", tc.key.Label(), got.Class, got.Reason, tc.wantCNSA2)
		}
	}
}

func TestAssessGroup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		group     string
		wantNIST  Class
		wantCNSA2 Class
	}{
		{"X25519MLKEM768", ClassPostQuantum, ClassBelowProfile},
		{"SecP256r1MLKEM768", ClassPostQuantum, ClassBelowProfile},
		{"SecP384r1MLKEM1024", ClassPostQuantum, ClassPostQuantum},
		{"X25519", ClassVulnerable, ClassVulnerable},
		{"P-256", ClassVulnerable, ClassVulnerable},
		{"P-384", ClassInterim, ClassInterim},
		{"P-521", ClassInterim, ClassInterim},
		{"ffdhe2048", ClassVulnerable, ClassVulnerable},
		{"", ClassUnknown, ClassUnknown},
		{"CurveID(9999)", ClassUnknown, ClassUnknown},
	} {
		if got := ProfileNIST.AssessGroup(tc.group); got.Class != tc.wantNIST {
			t.Errorf("nist group %q = %s, want %s", tc.group, got.Class, tc.wantNIST)
		}
		if got := ProfileCNSA2.AssessGroup(tc.group); got.Class != tc.wantCNSA2 {
			t.Errorf("cnsa2 group %q = %s, want %s", tc.group, got.Class, tc.wantCNSA2)
		}
	}
}

func TestKeyFromPodCertificateType(t *testing.T) {
	t.Parallel()
	for keyType, want := range map[string]string{
		"RSA3072":   "RSA-3072",
		"RSA4096":   "RSA-4096",
		"ECDSAP256": "ECDSA P-256",
		"ECDSAP384": "ECDSA P-384",
		"ECDSAP521": "ECDSA P-521",
		"ED25519":   "Ed25519",
		"MLDSA65":   "ML-DSA-65",
		"ML-DSA-87": "ML-DSA-87",
		"":          "Unknown",
		"SM2":       "Unknown",
	} {
		if got := KeyFromPodCertificateType(keyType).Label(); got != want {
			t.Errorf("KeyFromPodCertificateType(%q) = %q, want %q", keyType, got, want)
		}
	}
}

func TestKeyFromCertManager(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		algorithm string
		size      int
		want      string
	}{
		{"", 0, "RSA-2048"},
		{"RSA", 0, "RSA-2048"},
		{"RSA", 4096, "RSA-4096"},
		{"ECDSA", 0, "ECDSA P-256"},
		{"ECDSA", 256, "ECDSA P-256"},
		{"ECDSA", 384, "ECDSA P-384"},
		{"ECDSA", 521, "ECDSA P-521"},
		{"ECDSA", 999, "ECDSA"},
		{"Ed25519", 0, "Ed25519"},
		{"MLDSA", 0, "ML-DSA-44"},
		{"MLDSA", 65, "ML-DSA-65"},
		{"MLDSA", 87, "ML-DSA-87"},
		{"MLDSA", 12, "Unknown"},
		{"MLDSA65", 0, "ML-DSA-65"},
		{"ML-DSA-87", 0, "ML-DSA-87"},
		{"SM2", 0, "Unknown"},
	} {
		if got := KeyFromCertManager(tc.algorithm, tc.size).Label(); got != tc.want {
			t.Errorf("KeyFromCertManager(%q, %d) = %q, want %q", tc.algorithm, tc.size, got, tc.want)
		}
	}
}
