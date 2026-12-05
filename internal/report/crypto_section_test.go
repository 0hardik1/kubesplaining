package report

import (
	"context"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/analyzer/pqc"
	"github.com/0hardik1/kubesplaining/internal/cryptoinfo"
	"github.com/0hardik1/kubesplaining/internal/cryptoinfo/cryptotest"
	"github.com/0hardik1/kubesplaining/internal/models"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// cryptoSnapshot is a snapshot with a classical key exchange, an RSA-2048
// cluster CA in three namespaces, and two token signing keys.
func cryptoSnapshot(t *testing.T) models.Snapshot {
	t.Helper()
	describe := func(kind, name string, isCA bool) models.CertificateSummary {
		cert, err := cryptoinfo.DescribeCertificate(cryptotest.CertDER(t, kind, name, isCA))
		if err != nil {
			t.Fatalf("describe certificate: %v", err)
		}
		return cert
	}
	clusterCA := describe(cryptotest.RSA2048, "kubernetes", true)

	snapshot := models.NewSnapshot()
	snapshot.Metadata.ClusterVersion = "v1.31.4"
	snapshot.Crypto.APIServerTLS = &models.TLSObservation{
		Version:          "TLS 1.3",
		CipherSuite:      "TLS_AES_128_GCM_SHA256",
		KeyExchangeGroup: "X25519",
		MLKEM1024Probed:  true,
		Chain:            []models.CertificateSummary{describe(cryptotest.P384, "kube-apiserver", false), clusterCA},
	}
	for _, namespace := range []string{"default", "team-a", "team-b"} {
		clusterCA.Sources = append(clusterCA.Sources, models.CertificateSource{Kind: "ConfigMap", Namespace: namespace, Name: "kube-root-ca.crt", Field: "ca.crt", Role: models.CertRoleTrustAnchor})
	}
	snapshot.Crypto.Certificates = []models.CertificateSummary{clusterCA}
	snapshot.Crypto.ServiceAccountKeysObserved = true
	snapshot.Crypto.ServiceAccountKeys = []models.TokenSigningKey{
		{KeyID: "a-very-long-key-identifier-0123456789", Algorithm: "RS256", Key: models.KeyInfo{Algorithm: "RSA", Bits: 2048}},
		{KeyID: "pq", Algorithm: "ML-DSA-87", Key: models.KeyInfo{Algorithm: "ML-DSA-87"}},
	}
	snapshot.Resources.ServiceAccounts = []corev1.ServiceAccount{{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "default"}}}
	return snapshot
}

func groupByTitle(section CryptoSection, title string) *CryptoGroup {
	for i := range section.Groups {
		if section.Groups[i].Title == title {
			return &section.Groups[i]
		}
	}
	return nil
}

func TestBuildCryptoSection_EmptySnapshotHidesTab(t *testing.T) {
	t.Parallel()
	if section := buildCryptoSection(models.NewSnapshot(), ""); section.Show || len(section.Groups) != 0 {
		t.Fatalf("a snapshot with no cryptography should hide the tab: %+v", section)
	}
}

func TestBuildCryptoSection_ListsTheWholeInventory(t *testing.T) {
	t.Parallel()
	section := buildCryptoSection(cryptoSnapshot(t), "nist")
	if !section.Show || section.ProfileLabel != "NIST" || section.ProfileFlag != "nist" {
		t.Fatalf("section header = %+v", section)
	}

	exchange := groupByTitle(section, "Key exchange")
	if exchange == nil || len(exchange.Rows) != 1 {
		t.Fatalf("key exchange group = %+v", exchange)
	}
	if row := exchange.Rows[0]; row.Algorithm != "X25519" || row.Class != string(pqc.ClassVulnerable) || !strings.Contains(row.Detail, "ML-KEM-1024 hybrid: not supported") {
		t.Errorf("key exchange row = %+v", row)
	}

	chain := groupByTitle(section, "API server certificate")
	if chain == nil || len(chain.Rows) != 2 || chain.Rows[0].Where != "Leaf certificate" || chain.Rows[0].Class != string(pqc.ClassInterim) || chain.Rows[0].Expires != "2036-01-01" {
		t.Errorf("certificate chain group = %+v", chain)
	}

	// The cluster CA is in three ConfigMaps and in the serving chain: one row.
	anchors := groupByTitle(section, "Trusted CA certificates")
	if anchors == nil || len(anchors.Rows) != 1 {
		t.Fatalf("trust anchor group = %+v", anchors)
	}
	if row := anchors.Rows[0]; row.Algorithm != "RSA-2048" || !strings.Contains(row.Where+" "+row.Detail, "ConfigMap kube-root-ca.crt in 3 namespaces") {
		t.Errorf("trust anchor row = %+v", row)
	}

	// The accepted post-quantum key is listed too: the tab is an inventory,
	// not a second findings list.
	tokens := groupByTitle(section, "ServiceAccount token signing keys")
	if tokens == nil || len(tokens.Rows) != 2 {
		t.Fatalf("token key group = %+v", tokens)
	}
	if tokens.Rows[0].Where != "Key a-very-long-key-…" || tokens.Rows[1].Class != string(pqc.ClassPostQuantum) {
		t.Errorf("token key rows = %+v", tokens.Rows)
	}

	// Without the opt-in, the TLS Secrets table says how to turn it on.
	secrets := groupByTitle(section, "TLS Secrets")
	if secrets == nil || len(secrets.Rows) != 0 || !strings.Contains(secrets.Note, "--pqc-inspect-tls-secrets") {
		t.Errorf("TLS Secrets group = %+v", secrets)
	}
	// Features the cluster does not use get no empty table.
	if groupByTitle(section, "Pod certificates") != nil || groupByTitle(section, "cert-manager Certificates") != nil {
		t.Error("empty optional groups should be left out")
	}

	// Six rows, five certificates and keys: the cluster CA is in the serving
	// chain and in the trusted CAs, and it is counted once.
	if section.Total != 5 || section.NeedsAction != 4 {
		t.Errorf("Total = %d, NeedsAction = %d; want 5 and 4", section.Total, section.NeedsAction)
	}
	counts := map[string]int{}
	for _, entry := range section.Counts {
		counts[entry.Class] = entry.Count
	}
	if counts[string(pqc.ClassVulnerable)] != 3 || counts[string(pqc.ClassInterim)] != 1 || counts[string(pqc.ClassPostQuantum)] != 1 {
		t.Errorf("class counts = %v", counts)
	}
}

// The profile changes the class of a row, the same way it changes the findings.
func TestBuildCryptoSection_ProfileChangesClasses(t *testing.T) {
	t.Parallel()
	snapshot := cryptoSnapshot(t)
	snapshot.Crypto.ServiceAccountKeys = []models.TokenSigningKey{{Algorithm: "ML-DSA-65", Key: models.KeyInfo{Algorithm: "ML-DSA-65"}}}

	if row := groupByTitle(buildCryptoSection(snapshot, "nist"), "ServiceAccount token signing keys").Rows[0]; row.Class != string(pqc.ClassPostQuantum) {
		t.Errorf("ML-DSA-65 under nist = %s", row.Class)
	}
	section := buildCryptoSection(snapshot, "cnsa2")
	if row := groupByTitle(section, "ServiceAccount token signing keys").Rows[0]; row.Class != string(pqc.ClassBelowProfile) || section.ProfileLabel != "CNSA 2.0" {
		t.Errorf("ML-DSA-65 under cnsa2 = %s (profile %q)", row.Class, section.ProfileLabel)
	}
}

// Every pqc rule resolves to a technique card, so the Background block of a
// finding is not empty.
func TestPQCRulesHaveTechniqueCopy(t *testing.T) {
	t.Parallel()
	for _, rule := range []string{
		pqc.RuleKeyExchange, pqc.RuleServingCertificate, pqc.RuleTrustAnchor, pqc.RuleTokenKeys,
		pqc.RulePodCertificate, pqc.RuleCertManager, pqc.RuleRequests, pqc.RuleTLSSecrets,
	} {
		key := TechniqueKeyForFinding(models.Finding{RuleID: rule})
		if entry, ok := Techniques[key]; !ok || entry.Title == "" || entry.Plain == "" {
			t.Errorf("%s: no technique card (key %q)", rule, key)
		}
	}
}

func TestHTMLReportCryptographyTab(t *testing.T) {
	t.Parallel()
	snapshot := cryptoSnapshot(t)
	findings, err := pqc.New(pqc.Options{}).Analyze(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	dir := t.TempDir()
	if _, err := WriteWithOptions(dir, []string{"html"}, snapshot, findings, models.AdmissionSummary{}, models.TruncationInfo{}, Options{}); err != nil {
		t.Fatalf("write report: %v", err)
	}
	html := readReportHTML(t, dir)
	for _, want := range []string{
		`id="tabbtn-crypto"`,
		`<h1>Cryptography</h1>`,
		`<code>X25519</code>`,
		`pq-class pq-quantum-vulnerable`,
		`ConfigMap kube-root-ca.crt in 3 namespaces`,
		`href="#finding-KUBE-PQC-KEX-001"`,
		`Post-Quantum Cryptography`, // the module heading on the Findings tab
	} {
		if !strings.Contains(html, want) {
			t.Errorf("report.html does not contain %q", want)
		}
	}
	// No finding of the TLS Secret rule is listed, so its table has no link.
	if strings.Contains(html, `href="#finding-KUBE-PQC-TLSSECRET-001"`) {
		t.Error("a rule link points at a finding that is not in the report")
	}

	// Each pqc rule gets a Background card.
	for _, want := range []string{"Harvest now, decrypt later", "Signature forgery with a quantum computer"} {
		if !strings.Contains(html, want) {
			t.Errorf("report.html has no %q background card", want)
		}
	}

	// The tab is hidden in the least-privilege focus mode, when the scan did
	// not run the pqc module, and for a snapshot that shows no cryptography.
	for name, tc := range map[string]struct {
		snapshot models.Snapshot
		opts     Options
	}{
		"least privilege only": {snapshot, Options{LeastPrivilegeOnly: true, DefaultTab: "leastprivilege"}},
		"module skipped":       {snapshot, Options{PQCSkipped: true}},
		"no cryptography":      {models.NewSnapshot(), Options{}},
	} {
		dir := t.TempDir()
		if _, err := WriteWithOptions(dir, []string{"html"}, tc.snapshot, nil, models.AdmissionSummary{}, models.TruncationInfo{}, tc.opts); err != nil {
			t.Fatalf("%s: write report: %v", name, err)
		}
		if html := readReportHTML(t, dir); strings.Contains(html, `id="tabbtn-crypto"`) || strings.Contains(html, `id="tab-crypto"`) {
			t.Errorf("%s: the Cryptography tab should be hidden", name)
		}
	}
}
