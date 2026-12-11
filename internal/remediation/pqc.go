package remediation

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/models"
)

// ForPQC returns the structured remediation hint for a post-quantum readiness
// finding, or nil when the rule has no structured fix.
//
// Coverage:
//   - KUBE-PQC-PODCERT-001: a podCertificate projection with a flagged key
//     type. The hint is a JSON patch that sets keyType to ECDSAP384 (the
//     strongest classical value the Kubernetes v1.37 API has), plus Kyverno and
//     Gatekeeper policies that limit keyType for new workloads. A bare Pod gets
//     the policies only, because the volumes of a running Pod are immutable.
//   - KUBE-PQC-CERTMGR-001: cert-manager Certificates with a flagged key type.
//     The hint is Kyverno and Gatekeeper policies that limit spec.privateKey.
//     When the finding covers exactly one Certificate, it also carries a merge
//     patch for that Certificate.
//
// The other pqc rules have no patch. The API server certificate, the cluster
// CAs and the token signing key are control-plane settings, and their fix is a
// rotation procedure, not a kubectl command.
//
// The interim values (ECDSA P-384, RSA 3072) are deliberate. No Kubernetes
// release up to v1.37 has a post-quantum key type for these fields, so a patch
// that set one would be rejected. Both policies accept ML-DSA values already,
// so they do not block the move when the cluster supports it.
func ForPQC(ruleID string, finding models.Finding) *models.RemediationHint {
	switch ruleID {
	case "KUBE-PQC-PODCERT-001":
		return pqcPodCertificateHint(finding)
	case "KUBE-PQC-CERTMGR-001":
		return pqcCertManagerHint(finding)
	}
	return nil
}

// pqcPodCertificateEvidence is the subset of the PODCERT-001 evidence that the
// patch needs. A finding covers one workload and lists each podCertificate
// projection of it that needs action.
type pqcPodCertificateEvidence struct {
	PodSpecPath string `json:"pod_spec_path"`
	Volumes     []struct {
		VolumeIndex *int   `json:"volume_index"`
		SourceIndex *int   `json:"source_index"`
		Class       string `json:"class"`
	} `json:"volumes"`
}

// pqcInterimPodKeyType is the key type the patch sets.
const pqcInterimPodKeyType = "ECDSAP384"

// pqcVulnerableClass is the class that has a better classical value to move
// to. It matches pqc.ClassVulnerable; this package cannot import the analyzer.
const pqcVulnerableClass = "quantum-vulnerable"

func pqcPodCertificateHint(finding models.Finding) *models.RemediationHint {
	hint := &models.RemediationHint{
		KyvernoPolicy:    kyvernoRestrictPodCertificateKeyType,
		GatekeeperPolicy: gatekeeperRestrictPodCertificateKeyType,
	}

	// The volumes of a bare Pod are immutable, so a patch would be rejected.
	target, ok := patchTargetFromFinding(finding)
	if !ok || target.Kind == "Pod" {
		return hint
	}
	var evidence pqcPodCertificateEvidence
	if err := json.Unmarshal(finding.Evidence, &evidence); err != nil || evidence.PodSpecPath == "" {
		return hint
	}
	// One operation for each flagged projection. An interim key type has no
	// better classical value to move to, so it gets none.
	ops := make([]map[string]any, 0, len(evidence.Volumes))
	for _, volume := range evidence.Volumes {
		if volume.Class != pqcVulnerableClass || volume.VolumeIndex == nil || volume.SourceIndex == nil {
			continue
		}
		ops = append(ops, map[string]any{
			// "add" sets the member whether or not it exists already.
			"op":    "add",
			"path":  fmt.Sprintf("%s/volumes/%d/projected/sources/%d/podCertificate/keyType", evidence.PodSpecPath, *volume.VolumeIndex, *volume.SourceIndex),
			"value": pqcInterimPodKeyType,
		})
	}
	if len(ops) == 0 {
		return hint
	}
	if patch := jsonPatchHint(target, ops); patch != nil {
		hint.Patch = patch.Patch
	}
	return hint
}

// pqcCertManagerEvidence is the subset of the CERTMGR-001 evidence that the
// patch needs. A finding covers one issuer and lists its Certificates by key
// type.
type pqcCertManagerEvidence struct {
	Keys []struct {
		Class        string `json:"class"`
		Certificates []struct {
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"certificates"`
	} `json:"keys"`
}

func pqcCertManagerHint(finding models.Finding) *models.RemediationHint {
	hint := &models.RemediationHint{
		KyvernoPolicy:    kyvernoRestrictCertificateKeyAlgorithm,
		GatekeeperPolicy: gatekeeperRestrictCertificateKeyAlgorithm,
	}

	var evidence pqcCertManagerEvidence
	if err := json.Unmarshal(finding.Evidence, &evidence); err != nil {
		return hint
	}
	// A patch names one object. It is given only when exactly one Certificate
	// of the issuer has a flagged key type; for more, the policies and the
	// remediation steps apply.
	type ref struct{ namespace, name string }
	var flagged []ref
	for _, key := range evidence.Keys {
		if key.Class != pqcVulnerableClass {
			continue
		}
		for _, certificate := range key.Certificates {
			flagged = append(flagged, ref{certificate.Namespace, certificate.Name})
		}
	}
	if len(flagged) != 1 || flagged[0].name == "" {
		return hint
	}
	certificate := flagged[0]

	body, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"privateKey": map[string]any{
				"algorithm":      "ECDSA",
				"size":           384,
				"rotationPolicy": "Always",
			},
		},
	})
	if err != nil {
		return hint
	}
	// The command names the full resource. "certificate" alone is ambiguous on
	// a cluster where another API group also has a Certificate kind.
	parts := []string{"kubectl", "patch", "certificates.cert-manager.io", certificate.name}
	if certificate.namespace != "" {
		parts = append(parts, "-n", certificate.namespace)
	}
	parts = append(parts, "--type=merge", "-p", shellSingleQuote(string(body)))
	hint.Patch = &models.KubectlPatch{
		Type: "merge",
		Target: models.PatchTarget{
			Kind:       "Certificate",
			APIVersion: "cert-manager.io/v1",
			Namespace:  certificate.namespace,
			Name:       certificate.name,
		},
		Body:    body,
		Command: strings.Join(parts, " "),
	}
	return hint
}

// kyvernoRestrictCertificateKeyAlgorithm limits the private key of cert-manager
// Certificates. A Certificate with no spec.privateKey gets the cert-manager
// default (RSA 2048), so the policy needs the field to be present.
const kyvernoRestrictCertificateKeyAlgorithm = `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-certificate-key-algorithm
  annotations:
    policies.kyverno.io/title: Restrict cert-manager private key algorithms
    policies.kyverno.io/category: Post-Quantum Readiness
    policies.kyverno.io/severity: medium
    policies.kyverno.io/description: >-
      A cert-manager Certificate names the algorithm of the key that cert-manager
      generates. This policy accepts ML-DSA (post-quantum), ECDSA with size 384
      or 521, and RSA with size 3072 or more. It rejects RSA below 3072, ECDSA
      256, Ed25519, and a Certificate that leaves spec.privateKey out (the
      default is RSA 2048). Generated by kubesplaining for KUBE-PQC-CERTMGR-001.
spec:
  validationFailureAction: enforce
  background: true
  failurePolicy: Fail
  rules:
  - name: require-strong-private-key
    match:
      any:
      - resources:
          kinds:
          - cert-manager.io/v1/Certificate
    validate:
      message: >-
        spec.privateKey must request ML-DSA, ECDSA with size 384 or 521, or RSA
        with size 3072 or more.
      anyPattern:
      - spec:
          privateKey:
            algorithm: "MLDSA*"
      - spec:
          privateKey:
            algorithm: ECDSA
            size: ">=384"
      - spec:
          privateKey:
            algorithm: RSA
            size: ">=3072"
`

// kyvernoRestrictPodCertificateKeyType limits the keyType of podCertificate
// projected volumes. The equality anchors make the rule apply only to pods that
// have such a volume.
const kyvernoRestrictPodCertificateKeyType = `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-pod-certificate-key-type
  annotations:
    policies.kyverno.io/title: Restrict pod certificate key types
    policies.kyverno.io/category: Post-Quantum Readiness
    policies.kyverno.io/severity: medium
    policies.kyverno.io/description: >-
      A podCertificate projected volume names the type of the key pair that the
      kubelet generates for the pod. This policy accepts ECDSAP384, ECDSAP521,
      RSA3072, RSA4096 and any ML-DSA key type. It rejects ECDSAP256 and
      ED25519. Generated by kubesplaining for KUBE-PQC-PODCERT-001.
spec:
  validationFailureAction: enforce
  background: true
  failurePolicy: Fail
  rules:
  - name: require-strong-pod-certificate-key-type
` + podMatch + `    validate:
      message: >-
        A podCertificate volume must use keyType ECDSAP384, ECDSAP521, RSA3072,
        RSA4096 or an ML-DSA key type.
      pattern:
        spec:
          =(volumes):
          - =(projected):
              =(sources):
              - =(podCertificate):
                  keyType: "ECDSAP384 | ECDSAP521 | RSA3072 | RSA4096 | MLDSA*"
`

// gatekeeperRestrictCertificateKeyAlgorithm is the Gatekeeper equivalent of
// kyvernoRestrictCertificateKeyAlgorithm.
var gatekeeperRestrictCertificateKeyAlgorithm = constraintPair(
	"KubesplainingPqcCertificateKeyAlgorithm",
	`Require cert-manager Certificates to request ML-DSA, ECDSA with size 384 or 521, or RSA with size 3072 or more.`,
	[]matchKinds{{APIGroups: []string{"cert-manager.io"}, Kinds: []string{"Certificate"}}},
	regoCertificateKeyAlgorithm,
)

// regoCertificateKeyAlgorithm applies the cert-manager defaults before it
// checks the key: no algorithm means RSA, and no size means 2048 for RSA and
// 256 for ECDSA.
const regoCertificateKeyAlgorithm = `package kubesplainingpqccertificatekeyalgorithm

import future.keywords.contains
import future.keywords.if
import future.keywords.in

private_key := object.get(input.review.object.spec, "privateKey", {})

algorithm := upper(object.get(private_key, "algorithm", "RSA"))

default_size := 256 if algorithm == "ECDSA" else := 2048

size := object.get(private_key, "size", default_size)

accepted if startswith(algorithm, "MLDSA")

accepted if {
  algorithm == "ECDSA"
  size in {384, 521}
}

accepted if {
  algorithm == "RSA"
  size >= 3072
}

key_label := sprintf("%v %v", [algorithm, size]) if algorithm in {"RSA", "ECDSA"} else := algorithm

violation contains {"msg": msg} if {
  not accepted
  msg := sprintf("Certificate %q requests a %v key; use ML-DSA, ECDSA 384 or 521, or RSA 3072 or more", [input.review.object.metadata.name, key_label])
}
`

// gatekeeperRestrictPodCertificateKeyType is the Gatekeeper equivalent of
// kyvernoRestrictPodCertificateKeyType.
var gatekeeperRestrictPodCertificateKeyType = constraintPair(
	"KubesplainingPqcPodCertificateKeyType",
	`Require podCertificate projected volumes to use keyType ECDSAP384, ECDSAP521, RSA3072, RSA4096 or an ML-DSA key type.`,
	podWorkloadKinds(),
	regoPodCertificateKeyType,
)

// regoPodCertificateKeyType finds the pod spec of each workload kind and checks
// every podCertificate source in it.
const regoPodCertificateKeyType = `package kubesplainingpqcpodcertificatekeytype

import future.keywords.contains
import future.keywords.if
import future.keywords.in

pod_spec := input.review.object.spec if {
  input.review.object.kind == "Pod"
}

pod_spec := input.review.object.spec.jobTemplate.spec.template.spec if {
  input.review.object.kind == "CronJob"
}

pod_spec := input.review.object.spec.template.spec if {
  input.review.object.kind != "Pod"
  input.review.object.kind != "CronJob"
}

accepted(key_type) if key_type in {"ECDSAP384", "ECDSAP521", "RSA3072", "RSA4096"}

accepted(key_type) if startswith(key_type, "MLDSA")

violation contains {"msg": msg} if {
  some volume in pod_spec.volumes
  some source in volume.projected.sources
  key_type := source.podCertificate.keyType
  not accepted(key_type)
  msg := sprintf("volume %q requests a pod certificate with keyType %q; use ECDSAP384, ECDSAP521, RSA3072, RSA4096 or an ML-DSA key type", [volume.name, key_type])
}
`
