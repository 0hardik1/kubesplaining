package analyzer

import (
	"context"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/models"
)

// The engine merges findings that share a rule and a resource. This test runs
// the pqc module through the real engine and checks that every key type it
// found is still in the output: two key types under one issuer once came out
// as one finding with the title of the less urgent one.
func TestEnginePQCKeepsEveryKeyType(t *testing.T) {
	t.Parallel()
	snapshot := models.NewSnapshot()
	snapshot.Resources.CertManagerCertificates = []models.CertManagerCertificate{
		{Name: "web", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer", KeyAlgorithm: "RSA", KeySize: 2048},
		{Name: "api", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer", KeyAlgorithm: "RSA", KeySize: 2048},
		{Name: "edge", Namespace: "team-a", IssuerName: "internal", IssuerKind: "ClusterIssuer", KeyAlgorithm: "ECDSA", KeySize: 384},
	}

	result, err := NewWithConfig(Config{}).Analyze(context.Background(), snapshot, Options{
		OnlyModules: []string{"pqc"},
		Threshold:   models.SeverityInfo,
	})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("got %d findings, want 1 for the issuer: %+v", len(result.Findings), findingIDs(result.Findings))
	}
	finding := result.Findings[0]
	if finding.Severity != models.SeverityLow {
		t.Errorf("severity = %s, want low (the RSA-2048 Certificates set it)", finding.Severity)
	}
	if want := "3 cert-manager Certificates ask `ClusterIssuer/internal` for `RSA-2048` and `ECDSA P-384` keys"; finding.Title != want {
		t.Errorf("title = %q, want %q", finding.Title, want)
	}
}
