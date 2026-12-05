// The policy table: which public-key algorithms count as post-quantum, which
// are an interim classical choice, and which are flagged.
//
// Every classification lives in this file so one place can be checked against
// the published guidance. The Reason text of each class says where the
// classification comes from. Two sources are primary: the NIST post-quantum
// standards (FIPS 203, 204, 205) and the CNSA 2.0 suite. The split between
// "interim" and "flagged" elliptic curves follows the inventory wording of the
// December 2026 NSA advisory as quoted in press coverage; the advisory text
// itself was not available when this table was written, and the Reason text
// says so.
package pqc

import (
	"strconv"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/models"
)

// Profile selects how strict the policy table is.
type Profile string

const (
	// ProfileNIST accepts every NIST post-quantum standard at every parameter
	// set. It is the default.
	ProfileNIST Profile = "nist"
	// ProfileCNSA2 accepts only the CNSA 2.0 parameter sets: ML-KEM-1024 for
	// key establishment and ML-DSA-87 (or LMS) for signatures. A weaker
	// post-quantum parameter set is reported as below the profile.
	ProfileCNSA2 Profile = "cnsa2"
)

// Label is the display name of a profile.
func (p Profile) Label() string {
	if p == ProfileCNSA2 {
		return "CNSA 2.0"
	}
	return "NIST"
}

// ParseProfile resolves a --pqc-profile value. Empty selects the default.
func ParseProfile(value string) (Profile, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "nist":
		return ProfileNIST, true
	case "cnsa2", "cnsa-2", "cnsa2.0", "cnsa-2.0":
		return ProfileCNSA2, true
	default:
		return "", false
	}
}

// Class is the verdict of the policy table for one algorithm.
type Class string

const (
	// ClassPostQuantum is a NIST post-quantum standard that the profile accepts.
	ClassPostQuantum Class = "post-quantum"
	// ClassBelowProfile is a post-quantum algorithm at a parameter set the
	// profile does not accept. Only ProfileCNSA2 produces it.
	ClassBelowProfile Class = "below-profile"
	// ClassInterim is a classical algorithm that a quantum computer breaks, at
	// a strength the guidance accepts until a post-quantum option is available
	// (RSA 3072 or more, P-384, P-521).
	ClassInterim Class = "interim-classical"
	// ClassVulnerable is a classical algorithm the guidance says to find and
	// replace (RSA below 3072, P-256, EdDSA, X25519).
	ClassVulnerable Class = "quantum-vulnerable"
	// ClassUnknown is an algorithm the table does not know.
	ClassUnknown Class = "unknown"
)

// Label is the short display name of a class.
func (c Class) Label() string {
	switch c {
	case ClassPostQuantum:
		return "Post-quantum"
	case ClassBelowProfile:
		return "Below profile"
	case ClassInterim:
		return "Interim classical"
	case ClassVulnerable:
		return "Quantum-vulnerable"
	default:
		return "Unknown"
	}
}

// NeedsAction reports whether the class produces a finding. A post-quantum
// algorithm that the profile accepts does not.
func (c Class) NeedsAction() bool {
	return c != ClassPostQuantum
}

// Assessment is a class and the reason for it.
type Assessment struct {
	Class  Class  `json:"class"`
	Reason string `json:"reason"`
}

const (
	reasonPostQuantum = "A NIST post-quantum standard (FIPS 203, 204 or 205)."
	reasonHybrid      = "A hybrid group: a classical key exchange combined with ML-KEM (FIPS 203). An attacker must break both parts."
	reasonBelowCNSA   = "A NIST post-quantum standard, but below the CNSA 2.0 parameter set (ML-KEM-1024 for key establishment, ML-DSA-87 for signatures)."
	reasonNotInCNSA   = "A NIST post-quantum standard (FIPS 205) that is not part of the CNSA 2.0 suite."
	reasonRSAWeak     = "RSA below 3072 bits. A quantum computer breaks RSA at every size. This size also has only about 112 bits of classical strength, the level that NIST IR 8547 (draft) deprecates first."
	reasonRSAInterim  = "RSA at 3072 bits or more. A quantum computer still breaks it. CNSA 1.0 accepts this size, so it is an interim choice until a post-quantum signature is available."
	reasonECWeak      = "An elliptic curve other than P-384 or P-521. A quantum computer breaks every elliptic curve. Press coverage of the December 2026 NSA advisory quotes it as telling owners to inventory ECDH and ECDSA on these curves."
	reasonECInterim   = "P-384 or P-521. A quantum computer still breaks it. The NSA inventory wording, as quoted in press coverage, leaves these two curves out, and CNSA 1.0 accepts P-384, so it is an interim choice."
	reasonEdDSA       = "An Edwards-curve signature algorithm (Ed25519, Ed448). A quantum computer breaks it. Press coverage of the December 2026 NSA advisory quotes EdDSA in its inventory list."
	reasonX25519      = "X25519 or X448: a classical elliptic-curve key exchange with no post-quantum part. A quantum computer breaks it, so traffic recorded today can be decrypted later."
	reasonDSA         = "Finite-field DSA or Diffie-Hellman. A quantum computer breaks it, and it is already deprecated for classical reasons."
	reasonUnknown     = "kubesplaining does not recognize this algorithm, so it cannot say whether it is post-quantum."
	reasonNoGroup     = "The TLS library did not report the key-exchange group."
)

// AssessKey classifies a public key (of a certificate, a token signing key, a
// signing request, or a requested key type).
func (p Profile) AssessKey(key models.KeyInfo) Assessment {
	algorithm := key.Algorithm
	switch {
	case strings.HasPrefix(algorithm, "ML-DSA-"):
		if p == ProfileCNSA2 && algorithm != "ML-DSA-87" {
			return Assessment{ClassBelowProfile, reasonBelowCNSA}
		}
		return Assessment{ClassPostQuantum, reasonPostQuantum}
	case strings.HasPrefix(algorithm, "ML-KEM-"):
		if p == ProfileCNSA2 && algorithm != "ML-KEM-1024" {
			return Assessment{ClassBelowProfile, reasonBelowCNSA}
		}
		return Assessment{ClassPostQuantum, reasonPostQuantum}
	case strings.HasPrefix(algorithm, "SLH-DSA-"):
		if p == ProfileCNSA2 {
			return Assessment{ClassBelowProfile, reasonNotInCNSA}
		}
		return Assessment{ClassPostQuantum, reasonPostQuantum}
	case algorithm == "HSS-LMS":
		return Assessment{ClassPostQuantum, "A stateful hash-based signature (LMS), which NIST SP 800-208 and CNSA 2.0 accept."}
	case algorithm == "RSA":
		switch {
		case key.Bits == 0:
			return Assessment{ClassUnknown, "The RSA key size could not be read."}
		case key.Bits >= 3072:
			return Assessment{ClassInterim, reasonRSAInterim}
		default:
			return Assessment{ClassVulnerable, reasonRSAWeak}
		}
	case algorithm == "ECDSA":
		switch key.Curve {
		case "":
			return Assessment{ClassUnknown, "The elliptic curve could not be read."}
		case "P-384", "P-521":
			return Assessment{ClassInterim, reasonECInterim}
		default:
			return Assessment{ClassVulnerable, reasonECWeak}
		}
	case algorithm == "Ed25519", algorithm == "Ed448":
		return Assessment{ClassVulnerable, reasonEdDSA}
	case algorithm == "X25519", algorithm == "X448":
		return Assessment{ClassVulnerable, reasonX25519}
	case algorithm == "DSA":
		return Assessment{ClassVulnerable, reasonDSA}
	default:
		return Assessment{ClassUnknown, reasonUnknown}
	}
}

// AssessGroup classifies a TLS key-exchange group by its name.
func (p Profile) AssessGroup(group string) Assessment {
	switch group {
	case "":
		return Assessment{ClassUnknown, reasonNoGroup}
	case "SecP384r1MLKEM1024", "MLKEM1024":
		return Assessment{ClassPostQuantum, reasonHybrid}
	case "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768":
		if p == ProfileCNSA2 {
			return Assessment{ClassBelowProfile, reasonBelowCNSA}
		}
		return Assessment{ClassPostQuantum, reasonHybrid}
	case "P-384", "P-521":
		return Assessment{ClassInterim, reasonECInterim}
	case "X25519", "X448":
		return Assessment{ClassVulnerable, reasonX25519}
	case "P-256", "P-224":
		return Assessment{ClassVulnerable, reasonECWeak}
	}
	if strings.HasPrefix(group, "ffdhe") {
		return Assessment{ClassVulnerable, reasonDSA}
	}
	return Assessment{ClassUnknown, reasonUnknown}
}

// KeyFromPodCertificateType converts the keyType of a podCertificate projected
// volume ("ECDSAP256", "RSA3072") into a KeyInfo. The Kubernetes v1.37 API has
// no post-quantum value. The ML-DSA spellings are accepted so a cluster that
// gains them later is not reported as unknown.
func KeyFromPodCertificateType(keyType string) models.KeyInfo {
	upper := strings.ToUpper(strings.TrimSpace(keyType))
	switch upper {
	case "RSA3072":
		return models.KeyInfo{Algorithm: "RSA", Bits: 3072}
	case "RSA4096":
		return models.KeyInfo{Algorithm: "RSA", Bits: 4096}
	case "ECDSAP256":
		return models.KeyInfo{Algorithm: "ECDSA", Curve: "P-256"}
	case "ECDSAP384":
		return models.KeyInfo{Algorithm: "ECDSA", Curve: "P-384"}
	case "ECDSAP521":
		return models.KeyInfo{Algorithm: "ECDSA", Curve: "P-521"}
	case "ED25519":
		return models.KeyInfo{Algorithm: "Ed25519"}
	}
	if parameterSet, ok := mldsaParameterSet(upper); ok {
		return models.KeyInfo{Algorithm: "ML-DSA-" + parameterSet}
	}
	return models.KeyInfo{Algorithm: "Unknown"}
}

// KeyFromCertManager converts spec.privateKey of a cert-manager Certificate
// into a KeyInfo. An empty algorithm is the cert-manager default (RSA), and a
// zero size is the default for the algorithm (2048 for RSA, 256 for ECDSA).
//
// Two spellings are accepted for ML-DSA, because the cert-manager design
// document and its pull requests differ: `algorithm: MLDSA` with `size: 65`,
// and `algorithm: MLDSA65`.
func KeyFromCertManager(algorithm string, size int) models.KeyInfo {
	upper := strings.ToUpper(strings.TrimSpace(algorithm))
	switch upper {
	case "", "RSA":
		if size == 0 {
			size = 2048
		}
		return models.KeyInfo{Algorithm: "RSA", Bits: size}
	case "ECDSA":
		switch size {
		case 0, 256:
			return models.KeyInfo{Algorithm: "ECDSA", Curve: "P-256"}
		case 384:
			return models.KeyInfo{Algorithm: "ECDSA", Curve: "P-384"}
		case 521:
			return models.KeyInfo{Algorithm: "ECDSA", Curve: "P-521"}
		default:
			return models.KeyInfo{Algorithm: "ECDSA"}
		}
	case "ED25519":
		return models.KeyInfo{Algorithm: "Ed25519"}
	case "MLDSA", "ML-DSA":
		switch size {
		case 0:
			return models.KeyInfo{Algorithm: "ML-DSA-44"}
		case 44, 65, 87:
			return models.KeyInfo{Algorithm: "ML-DSA-" + strconv.Itoa(size)}
		default:
			return models.KeyInfo{Algorithm: "Unknown"}
		}
	}
	if parameterSet, ok := mldsaParameterSet(upper); ok {
		return models.KeyInfo{Algorithm: "ML-DSA-" + parameterSet}
	}
	return models.KeyInfo{Algorithm: "Unknown"}
}

// mldsaParameterSet reads "MLDSA65", "ML-DSA-65" or "ML_DSA_65" and returns
// the parameter set ("65").
func mldsaParameterSet(upper string) (string, bool) {
	compact := strings.NewReplacer("-", "", "_", "").Replace(upper)
	rest, ok := strings.CutPrefix(compact, "MLDSA")
	if !ok {
		return "", false
	}
	switch rest {
	case "44", "65", "87":
		return rest, true
	default:
		return "", false
	}
}

// classRank puts a post-quantum key below the profile under an interim
// classical key. ML-DSA-65 under the CNSA 2.0 profile is still post-quantum;
// RSA 3072 is not.
//
// Rank is the exported form, for callers that sort an inventory by urgency.
func (c Class) Rank() int { return classRank(c) }

func classRank(c Class) int {
	switch c {
	case ClassVulnerable:
		return 4
	case ClassUnknown:
		return 3
	case ClassInterim:
		return 2
	case ClassBelowProfile:
		return 1
	default:
		return 0
	}
}
