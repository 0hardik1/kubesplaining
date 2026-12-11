package pqc

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/cryptoinfo"
	"github.com/0hardik1/kubesplaining/internal/cryptoinfo/cryptotest"
	"github.com/0hardik1/kubesplaining/internal/models"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// summary describes a test certificate and attaches one source to it.
func summary(t *testing.T, kind, name string, isCA bool, source models.CertificateSource) models.CertificateSummary {
	t.Helper()
	cert, err := cryptoinfo.DescribeCertificate(cryptotest.CertDER(t, kind, name, isCA))
	if err != nil {
		t.Fatalf("describe %s certificate: %v", kind, err)
	}
	if source.Kind != "" {
		cert.Sources = []models.CertificateSource{source}
	}
	return cert
}

// fixtureSummary describes a certificate file from the cryptoinfo test data
// (the post-quantum certificates that the Go standard library cannot make).
func fixtureSummary(t *testing.T, file string, source models.CertificateSource) models.CertificateSummary {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "cryptoinfo", "testdata", file))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	certs, failed := cryptoinfo.CertificatesFromPEM(data)
	if failed != 0 || len(certs) != 1 {
		t.Fatalf("fixture %s: %d certificates, %d failures", file, len(certs), failed)
	}
	certs[0].Sources = []models.CertificateSource{source}
	return certs[0]
}

// observation builds a handshake result as a current collector records it
// against a Go server: when the first handshake negotiated a hybrid group, the
// second one (ML-KEM-1024 only) succeeded too.
func observation(t *testing.T, version, group, leafKind string) *models.TLSObservation {
	t.Helper()
	strict := ""
	if strings.Contains(group, "MLKEM") {
		strict = "SecP384r1MLKEM1024"
	}
	return &models.TLSObservation{
		MLKEM1024Probed:  version == "TLS 1.3",
		MLKEM1024Group:   strict,
		Version:          version,
		CipherSuite:      "TLS_AES_128_GCM_SHA256",
		KeyExchangeGroup: group,
		OfferedGroups:    []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "P-256", "P-384", "P-521"},
		Chain: []models.CertificateSummary{
			summary(t, leafKind, "kube-apiserver", false, models.CertificateSource{}),
			summary(t, cryptotest.RSA2048, "kubernetes", true, models.CertificateSource{}),
		},
		ChainVerified: true,
	}
}

func analyze(t *testing.T, opts Options, snapshot models.Snapshot) map[string]models.Finding {
	t.Helper()
	findings, err := New(opts).Analyze(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	out := map[string]models.Finding{}
	for _, finding := range findings {
		if _, dup := out[finding.ID]; dup {
			t.Fatalf("duplicate finding ID %q", finding.ID)
		}
		out[finding.ID] = finding
	}
	return out
}

func byRule(findings map[string]models.Finding, ruleID string) []models.Finding {
	var out []models.Finding
	for _, finding := range findings {
		if finding.RuleID == ruleID {
			out = append(out, finding)
		}
	}
	return out
}

func evidence(t *testing.T, finding models.Finding) map[string]any {
	t.Helper()
	out := map[string]any{}
	if err := json.Unmarshal(finding.Evidence, &out); err != nil {
		t.Fatalf("evidence of %s: %v", finding.ID, err)
	}
	return out
}

// A snapshot with no cryptography (a typical manifest scan) produces nothing.
func TestAnalyze_EmptySnapshotIsSilent(t *testing.T) {
	t.Parallel()
	snapshot := models.Snapshot{}
	snapshot.Metadata.ClusterVersion = "v1.29.0"
	snapshot.Resources.Nodes = []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "old"}, Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KubeletVersion: "v1.29.0"}}}}
	if findings := analyze(t, Options{}, snapshot); len(findings) != 0 {
		t.Fatalf("an old version alone must not produce a finding, got %v", ids(findings))
	}
	if !BuildInventory(snapshot, ProfileNIST).Empty() {
		t.Error("inventory of a snapshot with no cryptography should be empty")
	}
}

func TestAnalyze_KeyExchange(t *testing.T) {
	t.Parallel()
	// refused: the endpoint has a hybrid group but no ML-KEM-1024 one (a
	// control plane built with Go 1.24 or 1.25).
	refused := func(o *models.TLSObservation) { o.MLKEM1024Group = "" }
	// unprobed: an older snapshot, or a scan through an HTTPS proxy.
	unprobed := func(o *models.TLSObservation) { o.MLKEM1024Probed, o.MLKEM1024Group = false, "" }

	for _, tc := range []struct {
		name         string
		version      string
		group        string
		opts         Options
		adjust       func(*models.TLSObservation)
		wantSeverity models.Severity // empty: no finding
	}{
		{name: "hybrid negotiated", version: "TLS 1.3", group: "X25519MLKEM768"},
		{name: "classical X25519", version: "TLS 1.3", group: "X25519", wantSeverity: models.SeverityMedium},
		{name: "classical P-384 is still classical", version: "TLS 1.3", group: "P-384", wantSeverity: models.SeverityMedium},
		{name: "TLS 1.2", version: "TLS 1.2", group: "X25519", wantSeverity: models.SeverityMedium},
		{name: "TLS 1.2 without a group", version: "TLS 1.2", group: "", wantSeverity: models.SeverityMedium},
		{name: "enforce raises classical", version: "TLS 1.3", group: "X25519", opts: Options{Enforce: true}, wantSeverity: models.SeverityHigh},
		// A Go server picks X25519MLKEM768 when the client offers it. Under
		// cnsa2 the second handshake decides, not the first.
		{name: "cnsa2, endpoint has ML-KEM-1024", version: "TLS 1.3", group: "X25519MLKEM768", opts: Options{Profile: ProfileCNSA2}},
		{name: "cnsa2, endpoint refused ML-KEM-1024", version: "TLS 1.3", group: "X25519MLKEM768", opts: Options{Profile: ProfileCNSA2}, adjust: refused, wantSeverity: models.SeverityLow},
		{name: "cnsa2 enforce, endpoint refused ML-KEM-1024", version: "TLS 1.3", group: "X25519MLKEM768", opts: Options{Profile: ProfileCNSA2, Enforce: true}, adjust: refused, wantSeverity: models.SeverityHigh},
		{name: "cnsa2, no second handshake", version: "TLS 1.3", group: "X25519MLKEM768", opts: Options{Profile: ProfileCNSA2}, adjust: unprobed, wantSeverity: models.SeverityInfo},
		{name: "cnsa2, ML-KEM-1024 negotiated first", version: "TLS 1.3", group: "SecP384r1MLKEM1024", opts: Options{Profile: ProfileCNSA2}},
		{name: "nist ignores a refused ML-KEM-1024", version: "TLS 1.3", group: "X25519MLKEM768", adjust: refused},
		{name: "group not reported", version: "TLS 1.3", group: "", wantSeverity: models.SeverityInfo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			snapshot := models.Snapshot{}
			snapshot.Crypto.APIServerTLS = observation(t, tc.version, tc.group, cryptotest.RSA3072)
			if tc.adjust != nil {
				tc.adjust(snapshot.Crypto.APIServerTLS)
			}
			finding, found := analyze(t, tc.opts, snapshot)[RuleKeyExchange]
			if tc.wantSeverity == "" {
				if found {
					t.Fatalf("unexpected key-exchange finding: %s", finding.Title)
				}
				return
			}
			if !found {
				t.Fatal("expected a key-exchange finding")
			}
			if finding.Severity != tc.wantSeverity {
				t.Errorf("severity = %s, want %s", finding.Severity, tc.wantSeverity)
			}
			if finding.Category != models.CategoryDataExfiltration {
				t.Errorf("category = %s", finding.Category)
			}
		})
	}
}

// The version facts shape the remediation of the key-exchange finding. They
// are not findings of their own.
func TestAnalyze_KeyExchangeRemediationUsesVersions(t *testing.T) {
	t.Parallel()
	snapshot := models.Snapshot{}
	snapshot.Metadata.ClusterVersion = "v1.31.4"
	snapshot.Metadata.APIServerGoVersion = "go1.22.8"
	snapshot.Crypto.APIServerTLS = observation(t, "TLS 1.3", "X25519", cryptotest.RSA3072)
	for _, kubelet := range []string{"v1.31.4", "v1.33.0", "v1.30.1-eks-abc"} {
		snapshot.Resources.Nodes = append(snapshot.Resources.Nodes, corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "node-" + kubelet},
			Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KubeletVersion: kubelet}},
		})
	}

	finding := analyze(t, Options{}, snapshot)[RuleKeyExchange]
	steps := strings.Join(finding.RemediationSteps, "\n")
	for _, want := range []string{"Upgrade the control plane to Kubernetes v1.33", "v1.31.4", "go1.22.8", "2 of 3 nodes", "node-v1.30.1-eks-abc"} {
		if !strings.Contains(steps, want) {
			t.Errorf("remediation steps do not mention %q:\n%s", want, steps)
		}
	}
	if strings.Contains(steps, "node-v1.33.0") {
		t.Error("a v1.33 kubelet was listed as too old")
	}

	// A new control plane that still negotiates a classical group points at
	// what sits in front of it, not at an upgrade.
	snapshot.Metadata.ClusterVersion = "v1.35.0"
	snapshot.Resources.Nodes = nil
	steps = strings.Join(analyze(t, Options{}, snapshot)[RuleKeyExchange].RemediationSteps, "\n")
	if !strings.Contains(steps, "load balancer or proxy") || strings.Contains(steps, "Upgrade the control plane") {
		t.Errorf("unexpected steps for a v1.35 control plane:\n%s", steps)
	}
}

func TestAnalyze_ServingCertificate(t *testing.T) {
	t.Parallel()
	snapshot := models.Snapshot{}
	snapshot.Crypto.APIServerTLS = observation(t, "TLS 1.3", "X25519MLKEM768", cryptotest.RSA2048)
	finding, ok := analyze(t, Options{}, snapshot)[RuleServingCertificate]
	if !ok {
		t.Fatal("expected a serving-certificate finding for RSA-2048")
	}
	if finding.Severity != models.SeverityLow || !strings.Contains(finding.Title, "RSA-2048") {
		t.Errorf("finding = %s %q", finding.Severity, finding.Title)
	}
	if chain, _ := evidence(t, finding)["chain"].([]any); len(chain) != 2 {
		t.Errorf("evidence chain = %v", chain)
	}

	// RSA-3072 is the interim class: reported, but informational.
	snapshot.Crypto.APIServerTLS = observation(t, "TLS 1.3", "X25519MLKEM768", cryptotest.RSA3072)
	if finding := analyze(t, Options{Enforce: true}, snapshot)[RuleServingCertificate]; finding.Severity != models.SeverityInfo {
		t.Errorf("interim serving certificate severity = %s, want info even under enforce", finding.Severity)
	}
}

// One CA in many places is one finding. The handshake chain, ConfigMaps,
// APIServices and webhook bundles all feed the same index.
func TestAnalyze_TrustAnchorsDedupeByFingerprint(t *testing.T) {
	t.Parallel()
	snapshot := models.Snapshot{}
	snapshot.Crypto.APIServerTLS = observation(t, "TLS 1.3", "X25519MLKEM768", cryptotest.RSA3072)
	// The root of the serving chain is the cluster CA that the ConfigMaps
	// publish: one certificate, so one fingerprint.
	clusterCA := snapshot.Crypto.APIServerTLS.Chain[1]
	webhookCA := cryptotest.CertPEM(t, cryptotest.P256, "webhook-ca", true)
	for _, namespace := range []string{"default", "team-a", "team-b"} {
		clusterCA.Sources = append(clusterCA.Sources, models.CertificateSource{Kind: "ConfigMap", Namespace: namespace, Name: "kube-root-ca.crt", Field: "ca.crt", Role: models.CertRoleTrustAnchor})
	}
	snapshot.Crypto.Certificates = []models.CertificateSummary{
		clusterCA,
		summary(t, cryptotest.P384, "aggregator", true, models.CertificateSource{Kind: "APIService", Name: "v1beta1.metrics.k8s.io", Field: "spec.caBundle", Role: models.CertRoleTrustAnchor}),
	}
	snapshot.Resources.ValidatingWebhookConfigs = []admissionregistrationv1.ValidatingWebhookConfiguration{{
		ObjectMeta: metav1.ObjectMeta{Name: "policy"},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{
			{Name: "a.example.com", ClientConfig: admissionregistrationv1.WebhookClientConfig{CABundle: webhookCA}},
			{Name: "b.example.com", ClientConfig: admissionregistrationv1.WebhookClientConfig{CABundle: webhookCA}},
		},
	}}

	findings := analyze(t, Options{}, snapshot)
	anchors := byRule(findings, RuleTrustAnchor)
	if len(anchors) != 3 {
		t.Fatalf("got %d trust-anchor findings, want 3 (cluster CA, aggregator CA, webhook CA): %v", len(anchors), titles(anchors))
	}

	var rsa, p256, p384 *models.Finding
	for i := range anchors {
		switch {
		case strings.Contains(anchors[i].Title, "RSA-2048"):
			rsa = &anchors[i]
		case strings.Contains(anchors[i].Title, "ECDSA P-256"):
			p256 = &anchors[i]
		case strings.Contains(anchors[i].Title, "ECDSA P-384"):
			p384 = &anchors[i]
		}
	}
	if rsa == nil || p256 == nil || p384 == nil {
		t.Fatalf("missing an anchor finding: %v", titles(anchors))
	}
	// Three ConfigMaps plus the handshake chain.
	if count := evidence(t, *rsa)["source_count"]; count != float64(4) {
		t.Errorf("cluster CA source_count = %v, want 4", count)
	}
	// The cluster CA is in namespaced ConfigMaps only. The finding has no
	// resource and no namespace, so a namespace exclusion cannot hide it.
	if rsa.Resource != nil || rsa.Namespace != "" {
		t.Errorf("cluster CA finding is namespaced: resource=%+v namespace=%q", rsa.Resource, rsa.Namespace)
	}
	if p256.Resource == nil || p256.Resource.Kind != "ValidatingWebhookConfiguration" || p256.Resource.Name != "policy" {
		t.Errorf("webhook CA resource = %+v, want the webhook configuration", p256.Resource)
	}
	if count := evidence(t, *p256)["source_count"]; count != float64(2) {
		t.Errorf("webhook CA source_count = %v, want 2 (two webhooks, one CA)", count)
	}
	if rsa.Severity != models.SeverityLow || p256.Severity != models.SeverityLow {
		t.Errorf("flagged anchors should be low: %s %s", rsa.Severity, p256.Severity)
	}
	if p384.Severity != models.SeverityInfo {
		t.Errorf("P-384 anchor severity = %s, want info", p384.Severity)
	}
	if !strings.HasPrefix(rsa.ID, RuleTrustAnchor+"::") {
		t.Errorf("anchor ID = %q", rsa.ID)
	}
}

func TestAnalyze_PostQuantumAnchorsPass(t *testing.T) {
	t.Parallel()
	source := models.CertificateSource{Kind: "ConfigMap", Namespace: "default", Name: "kube-root-ca.crt", Field: "ca.crt", Role: models.CertRoleTrustAnchor}
	for _, tc := range []struct {
		file      string
		wantNIST  bool // a finding under the nist profile
		wantCNSA2 bool // a finding under the cnsa2 profile
	}{
		{file: "mldsa44.crt", wantCNSA2: true},
		{file: "mldsa65.crt", wantCNSA2: true},
		{file: "mldsa87.crt"},
		{file: "slh-dsa-sha2-128s.crt", wantCNSA2: true},
	} {
		snapshot := models.Snapshot{}
		snapshot.Crypto.Certificates = []models.CertificateSummary{fixtureSummary(t, tc.file, source)}
		if got := len(byRule(analyze(t, Options{}, snapshot), RuleTrustAnchor)) > 0; got != tc.wantNIST {
			t.Errorf("%s under nist: finding = %v, want %v", tc.file, got, tc.wantNIST)
		}
		cnsa := byRule(analyze(t, Options{Profile: ProfileCNSA2}, snapshot), RuleTrustAnchor)
		if got := len(cnsa) > 0; got != tc.wantCNSA2 {
			t.Errorf("%s under cnsa2: finding = %v, want %v", tc.file, got, tc.wantCNSA2)
		}
		for _, finding := range cnsa {
			if finding.Severity != models.SeverityInfo {
				t.Errorf("%s under cnsa2 severity = %s, want info", tc.file, finding.Severity)
			}
		}
		// Enforce must not raise a post-quantum key that is below the profile.
		// If it did, a move from RSA 3072 (informational) to ML-DSA-65 would
		// make the gate fail.
		enforced := byRule(analyze(t, Options{Profile: ProfileCNSA2, Enforce: true}, snapshot), RuleTrustAnchor)
		for _, finding := range enforced {
			if finding.Severity != models.SeverityInfo {
				t.Errorf("%s under cnsa2 with enforce severity = %s, want info", tc.file, finding.Severity)
			}
		}
	}
}

func TestAnalyze_TokenSigningKeys(t *testing.T) {
	t.Parallel()
	snapshot := models.Snapshot{}
	snapshot.Crypto.ServiceAccountKeysObserved = true
	snapshot.Crypto.ServiceAccountKeys = []models.TokenSigningKey{
		{KeyID: "new", Algorithm: "ES384", Key: models.KeyInfo{Algorithm: "ECDSA", Curve: "P-384"}},
		{KeyID: "old", Algorithm: "RS256", Key: models.KeyInfo{Algorithm: "RSA", Bits: 2048}},
	}
	snapshot.Resources.ServiceAccounts = []corev1.ServiceAccount{
		{ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: "default"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "irsa", Namespace: "apps", Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/app"}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "gke", Namespace: "apps", Annotations: map[string]string{"iam.gke.io/gcp-service-account": "app@project.iam.gserviceaccount.com"}}},
	}

	finding, ok := analyze(t, Options{}, snapshot)[RuleTokenKeys]
	if !ok {
		t.Fatal("expected a token-key finding")
	}
	// The weakest key decides the finding.
	if finding.Severity != models.SeverityLow || !strings.Contains(finding.Title, "RSA-2048") {
		t.Errorf("finding = %s %q", finding.Severity, finding.Title)
	}
	got := evidence(t, finding)
	if got["federated_service_accounts"] != float64(2) || got["service_accounts"] != float64(3) {
		t.Errorf("evidence counts = %v / %v", got["federated_service_accounts"], got["service_accounts"])
	}
	if !strings.Contains(finding.Description, "2 of 3 ServiceAccounts") {
		t.Errorf("description does not mention federation: %s", finding.Description)
	}

	// Only the interim key: informational.
	snapshot.Crypto.ServiceAccountKeys = snapshot.Crypto.ServiceAccountKeys[:1]
	if finding := analyze(t, Options{}, snapshot)[RuleTokenKeys]; finding.Severity != models.SeverityInfo {
		t.Errorf("P-384 token key severity = %s, want info", finding.Severity)
	}
}

func podCertificateVolume(name, keyType string) corev1.Volume {
	return corev1.Volume{
		Name: name,
		VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
			{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}},
			{PodCertificate: &corev1.PodCertificateProjection{SignerName: "example.com/mesh", KeyType: keyType}},
		}}},
	}
}

func TestAnalyze_PodCertificates(t *testing.T) {
	t.Parallel()
	controller := true
	snapshot := models.Snapshot{}
	snapshot.Resources.Deployments = []appsv1.Deployment{{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "apps"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Volumes: []corev1.Volume{
			{Name: "cache", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			podCertificateVolume("identity", "ECDSAP256"),
		}}}},
	}, {
		ObjectMeta: metav1.ObjectMeta{Name: "strong", Namespace: "apps"},
		Spec:       appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Volumes: []corev1.Volume{podCertificateVolume("identity", "ECDSAP384")}}}},
	}, {
		// Three projections in one workload: one finding, the weak ones patched.
		ObjectMeta: metav1.ObjectMeta{Name: "mesh", Namespace: "apps"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Volumes: []corev1.Volume{
			podCertificateVolume("strong", "ECDSAP384"),
			podCertificateVolume("weak-a", "ECDSAP256"),
			podCertificateVolume("weak-b", "ED25519"),
		}}}},
	}}
	snapshot.Resources.Pods = []corev1.Pod{{
		// Owned by the Deployment above: reported once, on the Deployment.
		ObjectMeta: metav1.ObjectMeta{Name: "api-abc", Namespace: "apps", OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-1", Controller: &controller}}},
		Spec:       corev1.PodSpec{Volumes: []corev1.Volume{podCertificateVolume("identity", "ECDSAP256")}},
	}, {
		ObjectMeta: metav1.ObjectMeta{Name: "bare", Namespace: "apps"},
		Spec:       corev1.PodSpec{Volumes: []corev1.Volume{podCertificateVolume("identity", "ED25519")}},
	}}

	findings := analyze(t, Options{}, snapshot)
	if got := len(byRule(findings, RulePodCertificate)); got != 4 {
		t.Fatalf("got %d pod-certificate findings, want 4 (one for each workload): %v", got, ids(findings))
	}

	weak := findings[RulePodCertificate+":Deployment:apps:api"]
	if weak.Severity != models.SeverityLow {
		t.Errorf("ECDSAP256 severity = %s, want low", weak.Severity)
	}
	got := evidence(t, weak)
	volumes, _ := got["volumes"].([]any)
	if len(volumes) != 1 || got["pod_spec_path"] != "/spec/template/spec" {
		t.Fatalf("evidence = %v", got)
	}
	if volume, _ := volumes[0].(map[string]any); volume["volume_index"] != float64(1) || volume["source_index"] != float64(1) || volume["volume"] != "identity" {
		t.Errorf("patch coordinates wrong: %v", volumes[0])
	}
	if weak.RemediationHint == nil || weak.RemediationHint.Patch == nil {
		t.Fatal("expected a JSON patch for the Deployment")
	}
	if want := "/spec/template/spec/volumes/1/projected/sources/1/podCertificate/keyType"; !strings.Contains(string(weak.RemediationHint.Patch.Body), want) {
		t.Errorf("patch body %s does not address %s", weak.RemediationHint.Patch.Body, want)
	}

	if strong := findings[RulePodCertificate+":Deployment:apps:strong"]; strong.Severity != models.SeverityInfo || strong.RemediationHint.Patch != nil {
		t.Errorf("ECDSAP384 finding = %s, patch %v; want info and no patch", strong.Severity, strong.RemediationHint.Patch)
	}
	bare := findings[RulePodCertificate+":Pod:apps:bare"]
	if bare.Severity != models.SeverityLow || bare.RemediationHint.Patch != nil || bare.RemediationHint.KyvernoPolicy == "" {
		t.Errorf("bare Pod finding = %s, hint %+v; want low, policies and no patch", bare.Severity, bare.RemediationHint)
	}

	mesh := findings[RulePodCertificate+":Deployment:apps:mesh"]
	if mesh.Severity != models.SeverityLow || !strings.Contains(mesh.Title, "3 pod certificates") {
		t.Errorf("mesh finding = %s %q; want low and a count of 3", mesh.Severity, mesh.Title)
	}
	if !containsTag(mesh.Tags, "pqc:"+string(ClassVulnerable)) {
		t.Errorf("the worst class names the finding: %v", mesh.Tags)
	}
	if mesh.RemediationHint == nil || mesh.RemediationHint.Patch == nil {
		t.Fatal("expected a JSON patch for the mesh Deployment")
	}
	body := string(mesh.RemediationHint.Patch.Body)
	for _, want := range []string{"/volumes/1/projected/sources/1/podCertificate/keyType", "/volumes/2/projected/sources/1/podCertificate/keyType"} {
		if !strings.Contains(body, want) {
			t.Errorf("patch body %s does not address %s", body, want)
		}
	}
	if strings.Contains(body, "/volumes/0/") {
		t.Errorf("the patch changes the ECDSAP384 volume, which is already the interim value: %s", body)
	}
}

func TestAnalyze_CertManagerOneFindingPerIssuer(t *testing.T) {
	t.Parallel()
	snapshot := models.Snapshot{}
	snapshot.Resources.CertManagerCertificates = []models.CertManagerCertificate{
		{Name: "web", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer"},                                       // default: RSA 2048
		{Name: "api", Namespace: "team-b", IssuerName: "internal", IssuerKind: "ClusterIssuer", KeyAlgorithm: "RSA", KeySize: 2048},   // same key type
		{Name: "edge", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer", KeyAlgorithm: "ECDSA", KeySize: 384}, // interim
		{Name: "pq", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer", KeyAlgorithm: "MLDSA", KeySize: 65},    // post-quantum
		{Name: "pq-old-spelling", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer", KeyAlgorithm: "MLDSA87"},  // post-quantum
		{Name: "local", Namespace: "team-a", IssuerName: "ns-issuer", KeyAlgorithm: "Ed25519"},                                        // namespaced Issuer
		{Name: "local", Namespace: "team-b", IssuerName: "ns-issuer", KeyAlgorithm: "Ed25519"},                                        // a different Issuer
		{Name: "only-interim", Namespace: "team-a", IssuerName: "strong", IssuerKind: "ClusterIssuer", KeyAlgorithm: "RSA", KeySize: 4096},
	}

	findings := analyze(t, Options{}, snapshot)
	if groups := byRule(findings, RuleCertManager); len(groups) != 4 {
		t.Fatalf("got %d cert-manager findings, want 4 (one for each issuer): %v", len(groups), ids(findings))
	}

	// The RSA-2048 and the ECDSA-384 Certificates are in one finding. The
	// post-quantum ones are not in it.
	internal := findings[RuleCertManager+":ClusterIssuer::internal"]
	if internal.Severity != models.SeverityLow || !containsTag(internal.Tags, "pqc:"+string(ClassVulnerable)) {
		t.Fatalf("internal issuer finding = %q %v, findings: %v", internal.Severity, internal.Tags, ids(findings))
	}
	if want := "3 cert-manager Certificates ask `ClusterIssuer/internal` for `RSA-2048` and `ECDSA P-384` keys"; internal.Title != want {
		t.Errorf("title = %q, want %q", internal.Title, want)
	}
	got := evidence(t, internal)
	keys, _ := got["keys"].([]any)
	if got["certificate_count"] != float64(3) || len(keys) != 2 {
		t.Fatalf("evidence = %v", got)
	}
	if worst, _ := keys[0].(map[string]any); worst["key"] != "RSA-2048" || worst["certificate_count"] != float64(2) {
		t.Errorf("the most urgent key type should be first: %v", keys[0])
	}
	if !strings.Contains(internal.Description, "1 of them does not set") {
		t.Errorf("description does not mention the defaulted Certificate: %s", internal.Description)
	}
	if internal.RemediationHint == nil || internal.RemediationHint.Patch != nil || internal.RemediationHint.GatekeeperPolicy == "" {
		t.Errorf("two flagged Certificates get policies and no single patch: %+v", internal.RemediationHint)
	}

	if strong := findings[RuleCertManager+":ClusterIssuer::strong"]; strong.Severity != models.SeverityInfo || strong.Title != "1 cert-manager Certificate asks `ClusterIssuer/strong` for `RSA-4096` keys" {
		t.Errorf("interim-only issuer = %s %q", strong.Severity, strong.Title)
	}
	for _, namespace := range []string{"team-a", "team-b"} {
		finding, ok := findings[RuleCertManager+":Issuer:"+namespace+":ns-issuer"]
		if !ok || finding.Namespace != namespace {
			t.Errorf("missing the namespaced Issuer finding for %s: %v", namespace, ids(findings))
			continue
		}
		if finding.RemediationHint.Patch == nil || !strings.Contains(finding.RemediationHint.Patch.Command, "certificates.cert-manager.io local -n "+namespace) {
			t.Errorf("one flagged Certificate should carry a merge patch: %+v", finding.RemediationHint.Patch)
		}
	}
}

func TestAnalyze_SigningRequests(t *testing.T) {
	t.Parallel()
	p256 := &models.KeyInfo{Algorithm: "ECDSA", Curve: "P-256"}
	snapshot := models.Snapshot{}
	snapshot.Resources.CertificateSigningRequests = []models.CSR{
		{Name: "csr-node-1", SignerName: "kubernetes.io/kube-apiserver-client-kubelet", RequestKey: p256},
		{Name: "csr-node-2", SignerName: "kubernetes.io/kube-apiserver-client-kubelet", RequestKey: p256},
		{Name: "csr-app", SignerName: "example.com/app", RequestKey: &models.KeyInfo{Algorithm: "RSA", Bits: 2048}},
		{Name: "csr-denied", SignerName: "example.com/app", RequestKey: p256, Conditions: []models.CSRCondition{{Type: "Denied", Status: "True"}}},
		{Name: "csr-no-key", SignerName: "example.com/app"},
	}

	findings := analyze(t, Options{Enforce: true}, snapshot)
	if got := len(byRule(findings, RuleRequests)); got != 2 {
		t.Fatalf("got %d request findings, want 2: %v", got, ids(findings))
	}
	kubelet := findings[RuleRequests+"::kubernetes.io/kube-apiserver-client-kubelet:ecdsa-p-256"]
	if kubelet.Severity != models.SeverityInfo {
		t.Errorf("kubelet request severity = %s, want info even under enforce (the kubelet picks the key)", kubelet.Severity)
	}
	if evidence(t, kubelet)["request_count"] != float64(2) {
		t.Errorf("kubelet request_count = %v", evidence(t, kubelet)["request_count"])
	}
	if app := findings[RuleRequests+"::example.com/app:rsa-2048"]; app.Severity != models.SeverityHigh {
		t.Errorf("application request severity under enforce = %s, want high", app.Severity)
	}
}

func TestAnalyze_TLSSecrets(t *testing.T) {
	t.Parallel()
	leaf := func(kind, cn, namespace, name string) models.CertificateSummary {
		return summary(t, kind, cn, false, models.CertificateSource{Kind: "Secret", Namespace: namespace, Name: name, Field: "tls.crt", Role: models.CertRoleLeaf})
	}
	snapshot := models.Snapshot{}
	snapshot.Crypto.TLSSecretsInspected = true
	snapshot.Crypto.Certificates = []models.CertificateSummary{
		leaf(cryptotest.RSA2048, "a.example.com", "web", "a-tls"),
		leaf(cryptotest.RSA2048, "b.example.com", "web", "b-tls"),
		leaf(cryptotest.P384, "c.example.com", "web", "c-tls"),
		leaf(cryptotest.Ed25519, "d.example.com", "edge", "d-tls"),
	}

	findings := analyze(t, Options{}, snapshot)
	if got := len(byRule(findings, RuleTLSSecrets)); got != 2 {
		t.Fatalf("got %d TLS Secret findings, want 2 (one for each namespace): %v", got, ids(findings))
	}
	// A leaf certificate is not a trust anchor.
	if got := len(byRule(findings, RuleTrustAnchor)); got != 0 {
		t.Errorf("leaf certificates produced %d trust-anchor findings", got)
	}
	web := findings[RuleTLSSecrets+":web"]
	got := evidence(t, web)
	keys, _ := got["keys"].([]any)
	if web.Severity != models.SeverityLow || web.Namespace != "web" || got["secret_count"] != float64(3) || len(keys) != 2 {
		t.Fatalf("web finding = %s ns=%q evidence=%v", web.Severity, web.Namespace, got)
	}
	if worst, _ := keys[0].(map[string]any); worst["key"] != "RSA-2048" || worst["secret_count"] != float64(2) {
		t.Errorf("the most urgent key type should be first: %v", keys[0])
	}
	if want := "3 TLS Secrets in namespace `web` hold `RSA-2048` and `ECDSA P-384` certificates"; web.Title != want {
		t.Errorf("title = %q, want %q", web.Title, want)
	}
	if edge := findings[RuleTLSSecrets+":edge"]; edge.Title != "1 TLS Secret in namespace `edge` holds `Ed25519` certificates" {
		t.Errorf("edge title = %q", edge.Title)
	}
}

// The engine merges findings that share a rule and a resource (dedupe in the
// analyzer package) and keeps only the first. So no two findings of this
// module may share that pair, or one of them is lost in the report.
func TestAnalyze_NoTwoFindingsShareRuleAndResource(t *testing.T) {
	t.Parallel()
	webhookSource := models.CertificateSource{Kind: "ValidatingWebhookConfiguration", Name: "policy", Field: "webhooks[0].clientConfig.caBundle", Role: models.CertRoleTrustAnchor}
	leaf := func(kind, cn, name string) models.CertificateSummary {
		return summary(t, kind, cn, false, models.CertificateSource{Kind: "Secret", Namespace: "web", Name: name, Field: "tls.crt", Role: models.CertRoleLeaf})
	}
	snapshot := models.Snapshot{}
	snapshot.Crypto.TLSSecretsInspected = true
	snapshot.Crypto.Certificates = []models.CertificateSummary{
		// Two CA certificates in the caBundle of one webhook: a CA rotation.
		summary(t, cryptotest.RSA2048, "old-ca", true, webhookSource),
		summary(t, cryptotest.P256, "new-ca", true, webhookSource),
		leaf(cryptotest.RSA2048, "a.example.com", "a-tls"),
		leaf(cryptotest.P256, "b.example.com", "b-tls"),
	}
	snapshot.Resources.CertManagerCertificates = []models.CertManagerCertificate{
		{Name: "web", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer"},
		{Name: "edge", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer", KeyAlgorithm: "ECDSA", KeySize: 256},
	}
	snapshot.Resources.Deployments = []appsv1.Deployment{{
		ObjectMeta: metav1.ObjectMeta{Name: "mesh", Namespace: "apps"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Volumes: []corev1.Volume{
			podCertificateVolume("a", "ECDSAP256"),
			podCertificateVolume("b", "ED25519"),
		}}}},
	}}

	findings := analyze(t, Options{}, snapshot)
	if got := len(byRule(findings, RuleTrustAnchor)); got != 2 {
		t.Fatalf("got %d trust-anchor findings, want 2 (one for each CA in the bundle): %v", got, ids(findings))
	}
	seen := map[string]string{}
	withResource := 0
	for id, finding := range findings {
		if finding.Resource == nil {
			continue
		}
		withResource++
		key := finding.RuleID + "|" + finding.Resource.Key()
		if other, ok := seen[key]; ok {
			t.Errorf("findings %q and %q share %q: the engine keeps only one of them", other, id, key)
		}
		seen[key] = id
	}
	// One CA points at the webhook, the other has no resource; plus the
	// issuer, the namespace and the workload.
	if withResource != 4 {
		t.Errorf("%d findings have a resource, want 4: %v", withResource, ids(findings))
	}
}

// Without Enforce, nothing is High or above, so a new module cannot break an
// existing --ci-mode gate. Every finding keeps Score and Severity in step.
func TestAnalyze_DefaultSeverityNeverGates(t *testing.T) {
	t.Parallel()
	snapshot := models.Snapshot{}
	snapshot.Crypto.APIServerTLS = observation(t, "TLS 1.2", "P-256", cryptotest.RSA2048)
	snapshot.Crypto.ServiceAccountKeys = []models.TokenSigningKey{{Algorithm: "RS256", Key: models.KeyInfo{Algorithm: "RSA", Bits: 2048}}}
	snapshot.Resources.CertManagerCertificates = []models.CertManagerCertificate{{Name: "web", Namespace: "a", IssuerName: "i"}}
	snapshot.Resources.Deployments = []appsv1.Deployment{{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "apps"},
		Spec:       appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Volumes: []corev1.Volume{podCertificateVolume("identity", "ECDSAP256")}}}},
	}}

	for _, opts := range []Options{{}, {Enforce: true}, {Profile: ProfileCNSA2}} {
		findings := analyze(t, opts, snapshot)
		if len(findings) < 5 {
			t.Fatalf("expected at least 5 findings, got %d", len(findings))
		}
		for id, finding := range findings {
			if !opts.Enforce && finding.Severity.Rank() >= models.SeverityHigh.Rank() {
				t.Errorf("%s is %s without --pqc-enforce", id, finding.Severity)
			}
			if opts.Enforce && finding.Severity != models.SeverityHigh {
				t.Errorf("%s is %s under enforce, want high (every entry here is in the flagged class)", id, finding.Severity)
			}
			if finding.Title == "" || finding.Description == "" || finding.Remediation == "" || len(finding.RemediationSteps) == 0 || len(finding.LearnMore) == 0 {
				t.Errorf("%s has incomplete content", id)
			}
			if !containsTag(finding.Tags, "module:pqc") {
				t.Errorf("%s has no module tag: %v", id, finding.Tags)
			}
			for _, text := range append([]string{finding.Title, finding.Description, finding.Impact, finding.Remediation}, append(finding.RemediationSteps, finding.AttackScenario...)...) {
				if strings.Contains(text, "\u2014") {
					t.Errorf("%s contains an em dash: %q", id, text)
				}
			}
		}
	}
}

// ids and titles keep a failure message short: a whole Finding is pages long.
func ids(findings map[string]models.Finding) []string {
	out := make([]string, 0, len(findings))
	for id := range findings {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func titles(findings []models.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, finding := range findings {
		out = append(out, finding.Title)
	}
	return out
}

func containsTag(tags []string, want string) bool {
	for _, tag := range tags {
		if tag == want {
			return true
		}
	}
	return false
}
