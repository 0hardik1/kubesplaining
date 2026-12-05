package remediation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/models"
	"gopkg.in/yaml.v3"
)

func pqcFinding(t *testing.T, ruleID string, resource *models.ResourceRef, evidence map[string]any) models.Finding {
	t.Helper()
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatalf("marshal evidence: %v", err)
	}
	return models.Finding{RuleID: ruleID, Resource: resource, Evidence: raw}
}

// podVolume is one entry of the "volumes" evidence of a PODCERT-001 finding.
func podVolume(volumeIndex, sourceIndex int, class string) map[string]any {
	return map[string]any{"volume_index": volumeIndex, "source_index": sourceIndex, "class": class}
}

func TestForPQC_PodCertificatePatch(t *testing.T) {
	t.Parallel()
	finding := pqcFinding(t, "KUBE-PQC-PODCERT-001",
		&models.ResourceRef{Kind: "CronJob", Namespace: "apps", Name: "report"},
		map[string]any{
			"pod_spec_path": "/spec/jobTemplate/spec/template/spec",
			"class":         "quantum-vulnerable",
			"volumes": []map[string]any{
				podVolume(2, 1, "quantum-vulnerable"),
				podVolume(3, 0, "interim-classical"), // already the interim value: no operation
				podVolume(4, 0, "quantum-vulnerable"),
			},
		})

	hint := ForPQC(finding.RuleID, finding)
	if hint == nil || hint.Patch == nil {
		t.Fatalf("expected a patch, got %+v", hint)
	}
	if hint.Patch.Type != "json" || hint.Patch.Target.APIVersion != "batch/v1" {
		t.Errorf("patch = %+v", hint.Patch)
	}
	var ops []map[string]any
	if err := json.Unmarshal(hint.Patch.Body, &ops); err != nil || len(ops) != 2 {
		t.Fatalf("patch body %s: %v", hint.Patch.Body, err)
	}
	if ops[0]["op"] != "add" || ops[0]["value"] != "ECDSAP384" ||
		ops[0]["path"] != "/spec/jobTemplate/spec/template/spec/volumes/2/projected/sources/1/podCertificate/keyType" {
		t.Errorf("patch op = %v", ops[0])
	}
	if ops[1]["path"] != "/spec/jobTemplate/spec/template/spec/volumes/4/projected/sources/0/podCertificate/keyType" {
		t.Errorf("second patch op = %v", ops[1])
	}
	if !strings.HasPrefix(hint.Patch.Command, "kubectl patch cronjob report -n apps --type=json -p ") {
		t.Errorf("command = %s", hint.Patch.Command)
	}
	if hint.KyvernoPolicy == "" || hint.GatekeeperPolicy == "" {
		t.Error("expected both admission policies")
	}
}

// No patch where it would be wrong: a bare Pod (its volumes are immutable), a
// key type that is already the strongest classical value, and evidence without
// the positions.
func TestForPQC_PodCertificateWithoutPatch(t *testing.T) {
	t.Parallel()
	evidence := func(path string, volumes ...map[string]any) map[string]any {
		return map[string]any{"pod_spec_path": path, "volumes": volumes}
	}
	deployment := &models.ResourceRef{Kind: "Deployment", Namespace: "apps", Name: "api"}
	for name, finding := range map[string]models.Finding{
		"bare pod":        pqcFinding(t, "KUBE-PQC-PODCERT-001", &models.ResourceRef{Kind: "Pod", Namespace: "apps", Name: "p"}, evidence("/spec", podVolume(0, 0, "quantum-vulnerable"))),
		"interim key":     pqcFinding(t, "KUBE-PQC-PODCERT-001", deployment, evidence("/spec/template/spec", podVolume(0, 0, "interim-classical"))),
		"no positions":    pqcFinding(t, "KUBE-PQC-PODCERT-001", deployment, evidence("/spec/template/spec", map[string]any{"class": "quantum-vulnerable"})),
		"no path":         pqcFinding(t, "KUBE-PQC-PODCERT-001", deployment, evidence("", podVolume(0, 0, "quantum-vulnerable"))),
		"no resource":     pqcFinding(t, "KUBE-PQC-PODCERT-001", nil, evidence("/spec/template/spec", podVolume(0, 0, "quantum-vulnerable"))),
		"broken evidence": {RuleID: "KUBE-PQC-PODCERT-001", Resource: deployment, Evidence: json.RawMessage(`{`)},
	} {
		hint := ForPQC(finding.RuleID, finding)
		if hint == nil || hint.Patch != nil {
			t.Errorf("%s: expected policies and no patch, got %+v", name, hint)
			continue
		}
		if hint.KyvernoPolicy == "" || hint.GatekeeperPolicy == "" {
			t.Errorf("%s: the admission policies are missing", name)
		}
	}
}

// certKey is one entry of the "keys" evidence of a CERTMGR-001 finding.
func certKey(class string, certificates ...[2]string) map[string]any {
	refs := make([]map[string]any, 0, len(certificates))
	for _, certificate := range certificates {
		refs = append(refs, map[string]any{"namespace": certificate[0], "name": certificate[1]})
	}
	return map[string]any{"class": class, "certificates": refs}
}

func TestForPQC_CertManager(t *testing.T) {
	t.Parallel()
	issuer := &models.ResourceRef{Kind: "ClusterIssuer", Name: "internal"}
	// One flagged Certificate, next to interim ones: the patch names it.
	one := pqcFinding(t, "KUBE-PQC-CERTMGR-001", issuer, map[string]any{"keys": []map[string]any{
		certKey("quantum-vulnerable", [2]string{"team-a", "it's-web"}),
		certKey("interim-classical", [2]string{"team-a", "edge"}, [2]string{"team-b", "edge"}),
	}})
	hint := ForPQC(one.RuleID, one)
	if hint == nil || hint.Patch == nil {
		t.Fatalf("expected a merge patch for a single Certificate, got %+v", hint)
	}
	if hint.Patch.Type != "merge" || hint.Patch.Target.Kind != "Certificate" || hint.Patch.Target.APIVersion != "cert-manager.io/v1" || hint.Patch.Target.Namespace != "team-a" {
		t.Errorf("patch target = %+v", hint.Patch.Target)
	}
	var body map[string]map[string]map[string]any
	if err := json.Unmarshal(hint.Patch.Body, &body); err != nil {
		t.Fatalf("patch body: %v", err)
	}
	if key := body["spec"]["privateKey"]; key["algorithm"] != "ECDSA" || key["size"] != float64(384) || key["rotationPolicy"] != "Always" {
		t.Errorf("patch body = %s", hint.Patch.Body)
	}
	// The full resource name avoids another API group's Certificate kind.
	if !strings.HasPrefix(hint.Patch.Command, "kubectl patch certificates.cert-manager.io it's-web -n team-a --type=merge -p ") {
		t.Errorf("command = %s", hint.Patch.Command)
	}

	many := pqcFinding(t, "KUBE-PQC-CERTMGR-001", issuer, map[string]any{"keys": []map[string]any{
		certKey("quantum-vulnerable", [2]string{"a", "x"}),
		certKey("quantum-vulnerable", [2]string{"b", "y"}),
	}})
	if hint := ForPQC(many.RuleID, many); hint == nil || hint.Patch != nil || hint.KyvernoPolicy == "" {
		t.Errorf("two flagged Certificates get policies and no single patch: %+v", hint)
	}
	interim := pqcFinding(t, "KUBE-PQC-CERTMGR-001", issuer, map[string]any{"keys": []map[string]any{
		certKey("interim-classical", [2]string{"a", "x"}),
	}})
	if hint := ForPQC(interim.RuleID, interim); hint == nil || hint.Patch != nil {
		t.Errorf("an interim key has no better classical value to patch to: %+v", hint)
	}
}

// The control-plane rules have a rotation procedure, not a kubectl command.
func TestForPQC_RulesWithoutHint(t *testing.T) {
	t.Parallel()
	for _, rule := range []string{"KUBE-PQC-KEX-001", "KUBE-PQC-CERT-001", "KUBE-PQC-TRUST-001", "KUBE-PQC-TOKEN-001", "KUBE-PQC-CSR-001", "KUBE-PQC-TLSSECRET-001", "KUBE-OTHER-001"} {
		if hint := ForPQC(rule, models.Finding{RuleID: rule}); hint != nil {
			t.Errorf("%s: expected no hint, got %+v", rule, hint)
		}
	}
}

// Every generated policy must be valid YAML with the fields its engine needs.
func TestForPQC_PoliciesAreWellFormed(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"kyverno certificate": kyvernoRestrictCertificateKeyAlgorithm,
		"kyverno pod":         kyvernoRestrictPodCertificateKeyType,
	} {
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("%s: not YAML: %v", name, err)
		}
		if doc["apiVersion"] != "kyverno.io/v1" || doc["kind"] != "ClusterPolicy" {
			t.Errorf("%s: apiVersion/kind = %v/%v", name, doc["apiVersion"], doc["kind"])
		}
		spec, _ := doc["spec"].(map[string]any)
		rules, _ := spec["rules"].([]any)
		if len(rules) != 1 {
			t.Fatalf("%s: expected one rule, got %d", name, len(rules))
		}
		rule, _ := rules[0].(map[string]any)
		if rule["match"] == nil || rule["validate"] == nil {
			t.Errorf("%s: the rule has no match or validate block", name)
		}
		if strings.Contains(text, "\u2014") || strings.Contains(text, "\t") {
			t.Errorf("%s: contains an em dash or a tab", name)
		}
	}

	for name, text := range map[string]string{
		"gatekeeper certificate": gatekeeperRestrictCertificateKeyAlgorithm,
		"gatekeeper pod":         gatekeeperRestrictPodCertificateKeyType,
	} {
		parts := strings.Split(text, "\n---\n")
		if len(parts) != 2 {
			t.Fatalf("%s: expected a ConstraintTemplate and a Constraint, got %d documents", name, len(parts))
		}
		var template, constraint map[string]any
		if err := yaml.Unmarshal([]byte(parts[0]), &template); err != nil {
			t.Fatalf("%s: template is not YAML: %v", name, err)
		}
		if err := yaml.Unmarshal([]byte(parts[1]), &constraint); err != nil {
			t.Fatalf("%s: constraint is not YAML: %v", name, err)
		}
		if template["kind"] != "ConstraintTemplate" {
			t.Errorf("%s: template kind = %v", name, template["kind"])
		}
		spec, _ := template["spec"].(map[string]any)
		targets, _ := spec["targets"].([]any)
		target, _ := targets[0].(map[string]any)
		rego, _ := target["rego"].(string)
		if !strings.Contains(rego, "package kubesplainingpqc") || !strings.Contains(rego, "violation contains") {
			t.Errorf("%s: the Rego has no package or violation rule:\n%s", name, rego)
		}
		crd, _ := spec["crd"].(map[string]any)
		names, _ := crd["spec"].(map[string]any)["names"].(map[string]any)
		if constraint["kind"] != names["kind"] {
			t.Errorf("%s: constraint kind %v does not match the template kind %v", name, constraint["kind"], names["kind"])
		}
	}
}
