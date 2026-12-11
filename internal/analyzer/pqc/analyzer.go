// Package pqc reports where a cluster still depends on public-key cryptography
// that a quantum computer can break, so the owner can plan the move to the NIST
// post-quantum standards (ML-KEM, ML-DSA).
//
// The rules fall into two groups, because the two threats are different:
//
//   - Key exchange (KUBE-PQC-KEX-001). Recorded traffic can be decrypted later,
//     so a classical key exchange is a risk today. Kubernetes can already fix
//     it: v1.33 and later negotiate the X25519MLKEM768 hybrid group. The rule
//     fires on what one TLS handshake with the API endpoint observed, not on a
//     version number.
//   - Signatures and identity (the other rules): the API server certificate,
//     trusted CAs, the ServiceAccount token signing key, pod certificates,
//     cert-manager Certificates, signing requests and TLS Secrets. A signature
//     must be forged while the key is still trusted, so these are an inventory
//     to plan from. Kubernetes v1.37 and earlier cannot issue ML-DSA keys for
//     most of them, and the remediation text says so.
//
// Honest limits, which the finding text repeats:
//
//   - The handshake shows the path from the scanner to the API endpoint. It
//     does not show kubelet, etcd, webhook or service-mesh connections.
//   - A component version is context, not a finding. An old kubelet appears in
//     the remediation steps of the key-exchange finding, not as its own rule.
//   - Severity is low by default. Nothing here is exploitable today, and a new
//     module must not break an existing --ci-mode gate. Options.Enforce raises
//     the findings that have a fix today to High, for teams that want a gate.
package pqc

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/models"
	"github.com/0hardik1/kubesplaining/internal/remediation"
	"github.com/0hardik1/kubesplaining/internal/scoring"
)

// Rule identifiers.
const (
	RuleKeyExchange        = "KUBE-PQC-KEX-001"
	RuleServingCertificate = "KUBE-PQC-CERT-001"
	RuleTrustAnchor        = "KUBE-PQC-TRUST-001"
	RuleTokenKeys          = "KUBE-PQC-TOKEN-001"
	RulePodCertificate     = "KUBE-PQC-PODCERT-001"
	RuleCertManager        = "KUBE-PQC-CERTMGR-001"
	RuleRequests           = "KUBE-PQC-CSR-001"
	RuleTLSSecrets         = "KUBE-PQC-TLSSECRET-001"
)

// Options tunes the module.
type Options struct {
	// Profile selects the policy table. Empty means ProfileNIST.
	Profile Profile
	// Enforce raises two kinds of finding to High, so a --ci-mode gate fails on
	// them: a key exchange that does not meet the profile, and a key in the
	// flagged class (RSA below 3072, P-256, EdDSA). An interim classical key
	// (RSA 3072 or more, P-384) and a post-quantum key below the profile stay
	// informational, so a cluster that did the interim work passes the gate,
	// and a move to a post-quantum key never makes the gate fail.
	Enforce bool
}

// Analyzer produces post-quantum readiness findings from a snapshot.
type Analyzer struct {
	opts Options
}

// New returns a pqc analyzer.
func New(opts Options) *Analyzer {
	if opts.Profile == "" {
		opts.Profile = ProfileNIST
	}
	return &Analyzer{opts: opts}
}

// Name returns the module identifier used by the engine.
func (a *Analyzer) Name() string {
	return "pqc"
}

// Analyze builds the cryptography inventory and emits one finding for each
// entry that needs action.
func (a *Analyzer) Analyze(_ context.Context, snapshot models.Snapshot) ([]models.Finding, error) {
	inv := BuildInventory(snapshot, a.opts.Profile)
	findings := make([]models.Finding, 0)
	seen := map[string]struct{}{}
	add := func(finding models.Finding) {
		if _, ok := seen[finding.ID]; ok {
			return
		}
		seen[finding.ID] = struct{}{}
		finding.RemediationHint = remediation.ForPQC(finding.RuleID, finding)
		findings = append(findings, finding)
	}

	// KUBE-PQC-KEX-001: the observed key exchange of the API endpoint.
	if endpoint := inv.Endpoint; endpoint != nil && endpoint.Assessment.Class.NeedsAction() {
		severity, score := a.keyExchangeSeverity(endpoint.Assessment.Class)
		add(a.finding(findingSpec{
			ID:       RuleKeyExchange,
			RuleID:   RuleKeyExchange,
			Severity: severity,
			Score:    score,
			Category: models.CategoryDataExfiltration,
			Check:    "keyExchange",
			Class:    endpoint.Assessment.Class,
			Evidence: map[string]any{
				"tls_version":              endpoint.TLSVersion,
				"cipher_suite":             endpoint.CipherSuite,
				"key_exchange_group":       endpoint.Group,
				"offered_groups":           endpoint.OfferedGroups,
				"mlkem1024_probed":         endpoint.MLKEM1024Probed,
				"mlkem1024_supported":      endpoint.MLKEM1024Supported,
				"class":                    endpoint.Assessment.Class,
				"profile":                  inv.Profile,
				"cluster_version":          inv.Versions.ClusterVersion,
				"api_server_go_version":    inv.Versions.GoVersion,
				"nodes":                    inv.Versions.NodeCount,
				"nodes_with_kubelet_older": inv.Versions.NodesBelowHybrid,
				"observed_path":            "scanner to API endpoint",
			},
			Content: contentKeyExchange(*endpoint, inv.Versions, inv.Profile),
		}))
	}

	// KUBE-PQC-CERT-001: the serving certificate the API endpoint presented.
	if len(inv.ServingChain) > 0 && inv.ServingChain[0].Assessment.Class.NeedsAction() {
		leaf := inv.ServingChain[0]
		chain := make([]map[string]any, 0, len(inv.ServingChain))
		for _, entry := range inv.ServingChain {
			chain = append(chain, map[string]any{
				"position":            entry.Position,
				"key":                 entry.Certificate.Key.Label(),
				"signature_algorithm": entry.Certificate.SignatureAlgorithm,
				"not_after":           entry.Certificate.NotAfter,
				"fingerprint":         entry.Certificate.Fingerprint,
				"class":               entry.Assessment.Class,
			})
		}
		severity, score := a.signatureSeverity(leaf.Assessment.Class, 3.0)
		add(a.finding(findingSpec{
			ID:       RuleServingCertificate,
			RuleID:   RuleServingCertificate,
			Severity: severity,
			Score:    score,
			Category: models.CategoryPrivilegeEscalation,
			Check:    "servingCertificate",
			Class:    leaf.Assessment.Class,
			Evidence: map[string]any{
				"key":                 leaf.Certificate.Key.Label(),
				"signature_algorithm": leaf.Certificate.SignatureAlgorithm,
				"not_after":           leaf.Certificate.NotAfter,
				"class":               leaf.Assessment.Class,
				"profile":             inv.Profile,
				"chain":               chain,
				"cluster_version":     inv.Versions.ClusterVersion,
			},
			Content: contentServingCertificate(leaf, inv.ServingChain, inv.Versions),
		}))
	}

	// KUBE-PQC-TRUST-001: one finding for each unique trusted CA certificate,
	// however many objects carry it.
	anchorResources := map[string]struct{}{}
	for _, anchor := range inv.TrustAnchors {
		if !anchor.Assessment.Class.NeedsAction() {
			continue
		}
		sources := make([]string, 0, len(anchor.Certificate.Sources))
		for _, source := range anchor.Certificate.Sources {
			sources = append(sources, source.Label())
		}
		severity, score := a.signatureSeverity(anchor.Assessment.Class, 3.5)
		spec := findingSpec{
			ID:       fmt.Sprintf("%s::%s", RuleTrustAnchor, shortFingerprint(anchor.Certificate.Fingerprint)),
			RuleID:   RuleTrustAnchor,
			Severity: severity,
			Score:    score,
			Category: models.CategoryPrivilegeEscalation,
			Check:    "trustAnchor",
			Class:    anchor.Assessment.Class,
			Evidence: map[string]any{
				"key":                 anchor.Certificate.Key.Label(),
				"signature_algorithm": anchor.Certificate.SignatureAlgorithm,
				"fingerprint":         anchor.Certificate.Fingerprint,
				"not_before":          anchor.Certificate.NotBefore,
				"not_after":           anchor.Certificate.NotAfter,
				"is_ca":               anchor.Certificate.IsCA,
				"self_signed":         anchor.Certificate.SelfSigned,
				"class":               anchor.Assessment.Class,
				"profile":             inv.Profile,
				"source_count":        len(sources),
				"sources":             sources,
			},
			Content: contentTrustAnchor(anchor, inv.Versions),
		}
		// A trusted CA is a cluster-level fact, so the finding has no
		// namespace: the same CA is usually in many namespaces, and a namespace
		// exclusion (kube-system in the standard preset) must not hide it. The
		// finding points at a cluster-scoped object that carries the CA when
		// there is one. Evidence lists every source.
		//
		// Two CA certificates can be in one object (a caBundle with the old
		// and the new CA during a rotation). The engine merges findings that
		// share a rule and a resource, so each object is the resource of one
		// finding only. A CA whose objects are all taken has no resource.
		for _, source := range clusterScopedSources(anchor.Certificate.Sources) {
			resource := &models.ResourceRef{Kind: source.Kind, Name: source.Name, APIGroup: apiGroupForKind(source.Kind)}
			if _, taken := anchorResources[resource.Key()]; taken {
				continue
			}
			anchorResources[resource.Key()] = struct{}{}
			spec.Resource = resource
			break
		}
		add(a.finding(spec))
	}

	// KUBE-PQC-TOKEN-001: the ServiceAccount token signing keys.
	if worst, ok := worstTokenKey(inv.TokenKeys); ok && worst.Assessment.Class.NeedsAction() {
		keys := make([]map[string]any, 0, len(inv.TokenKeys))
		for _, key := range inv.TokenKeys {
			keys = append(keys, map[string]any{
				"key_id":    key.Key.KeyID,
				"algorithm": key.Key.Algorithm,
				"key":       key.Key.Key.Label(),
				"class":     key.Assessment.Class,
			})
		}
		severity, score := a.signatureSeverity(worst.Assessment.Class, 3.5)
		add(a.finding(findingSpec{
			ID:       RuleTokenKeys,
			RuleID:   RuleTokenKeys,
			Severity: severity,
			Score:    score,
			Category: models.CategoryPrivilegeEscalation,
			Check:    "tokenSigningKey",
			Class:    worst.Assessment.Class,
			Evidence: map[string]any{
				"keys":                       keys,
				"class":                      worst.Assessment.Class,
				"profile":                    inv.Profile,
				"service_accounts":           inv.ServiceAccounts,
				"federated_service_accounts": inv.FederatedServiceAccounts,
				"cluster_version":            inv.Versions.ClusterVersion,
			},
			Content: contentTokenKeys(worst, inv.TokenKeys, inv),
		}))
	}

	// The three rules below report on a resource: a workload, an issuer, a
	// namespace. The engine merges findings that share a rule and a resource
	// (see dedupe in the analyzer package), so each of them emits one finding
	// for a resource and lists every key type in its evidence.

	// KUBE-PQC-PODCERT-001: one finding for each workload that asks for a pod
	// certificate with a key type that needs action.
	podItems := keepActionable(inv.PodCertificates, func(item PodCertificateItem) Class { return item.Assessment.Class })
	for _, items := range groupInOrder(podItems, func(item PodCertificateItem) string {
		return item.WorkloadKind + "/" + item.Namespace + "/" + item.Name
	}) {
		sort.SliceStable(items, func(i, j int) bool {
			return classRank(items[i].Assessment.Class) > classRank(items[j].Assessment.Class)
		})
		first := items[0]
		classes := make([]Class, 0, len(items))
		volumes := make([]map[string]any, 0, len(items))
		for _, item := range items {
			classes = append(classes, item.Assessment.Class)
			volumes = append(volumes, map[string]any{
				"volume":       item.Volume,
				"volume_index": item.VolumeIndex,
				"source_index": item.SourceIndex,
				"signer_name":  item.SignerName,
				"key_type":     item.KeyType,
				"key":          item.Key.Label(),
				"class":        item.Assessment.Class,
			})
		}
		class, severity, score := a.worstSignature(classes, 3.0)
		add(a.finding(findingSpec{
			ID:        fmt.Sprintf("%s:%s:%s:%s", RulePodCertificate, first.WorkloadKind, first.Namespace, first.Name),
			RuleID:    RulePodCertificate,
			Severity:  severity,
			Score:     score,
			Category:  models.CategoryPrivilegeEscalation,
			Check:     "podCertificateKeyType",
			Class:     class,
			Namespace: first.Namespace,
			Resource:  &models.ResourceRef{Kind: first.WorkloadKind, Name: first.Name, Namespace: first.Namespace, APIGroup: apiGroupForKind(first.WorkloadKind)},
			Evidence: map[string]any{
				"pod_spec_path":     PodSpecPath(first.WorkloadKind),
				"class":             class,
				"profile":           inv.Profile,
				"certificate_count": len(volumes),
				"volumes":           volumes,
			},
			Content: contentPodCertificate(items),
		}))
	}

	// KUBE-PQC-CERTMGR-001: cert-manager Certificates, one finding for each
	// issuer.
	certGroups := keepActionable(inv.CertManager, func(group CertManagerGroup) Class { return group.Assessment.Class })
	for _, groups := range groupInOrder(certGroups, func(group CertManagerGroup) string {
		return group.IssuerKind + "/" + group.IssuerNamespace + "/" + group.IssuerName
	}) {
		sort.SliceStable(groups, func(i, j int) bool {
			return classRank(groups[i].Assessment.Class) > classRank(groups[j].Assessment.Class)
		})
		first := groups[0]
		classes := make([]Class, 0, len(groups))
		keys := make([]map[string]any, 0, len(groups))
		total := 0
		for _, group := range groups {
			classes = append(classes, group.Assessment.Class)
			total += len(group.Certificates)
			keys = append(keys, map[string]any{
				"key":               group.Key.Label(),
				"class":             group.Assessment.Class,
				"certificate_count": len(group.Certificates),
				"certificates":      group.Certificates,
			})
		}
		class, severity, score := a.worstSignature(classes, 3.0)
		add(a.finding(findingSpec{
			ID:        fmt.Sprintf("%s:%s:%s:%s", RuleCertManager, first.IssuerKind, first.IssuerNamespace, first.IssuerName),
			RuleID:    RuleCertManager,
			Severity:  severity,
			Score:     score,
			Category:  models.CategoryPrivilegeEscalation,
			Check:     "certManagerKeyAlgorithm",
			Class:     class,
			Namespace: first.IssuerNamespace,
			Resource:  &models.ResourceRef{Kind: first.IssuerKind, Name: first.IssuerName, Namespace: first.IssuerNamespace, APIGroup: "cert-manager.io"},
			Evidence: map[string]any{
				"issuer_kind":       first.IssuerKind,
				"issuer_namespace":  first.IssuerNamespace,
				"issuer_name":       first.IssuerName,
				"class":             class,
				"profile":           inv.Profile,
				"certificate_count": total,
				"keys":              keys,
			},
			Content: contentCertManager(groups),
		}))
	}

	// KUBE-PQC-CSR-001: recent signing requests, one finding for each signer
	// and key type. The kubelet chooses the key type of its own requests, so
	// those stay informational even under Enforce: the operator cannot fix them.
	for _, group := range inv.Requests {
		if !group.Assessment.Class.NeedsAction() {
			continue
		}
		severity, score := a.signatureSeverity(group.Assessment.Class, 2.5)
		if group.KubeletSigner {
			severity, score = models.SeverityInfo, 1.0
		}
		add(a.finding(findingSpec{
			ID:       fmt.Sprintf("%s::%s:%s", RuleRequests, group.SignerName, keySlug(group.Key)),
			RuleID:   RuleRequests,
			Severity: severity,
			Score:    score,
			Category: models.CategoryPrivilegeEscalation,
			Check:    "signingRequestKey",
			Class:    group.Assessment.Class,
			Evidence: map[string]any{
				"signer_name":    group.SignerName,
				"key":            group.Key.Label(),
				"class":          group.Assessment.Class,
				"profile":        inv.Profile,
				"request_count":  len(group.Requests),
				"requests":       group.Requests,
				"kubelet_signer": group.KubeletSigner,
			},
			Content: contentRequests(group),
		}))
	}

	// KUBE-PQC-TLSSECRET-001: TLS Secrets (opt-in), one finding for each
	// namespace.
	secretGroups := keepActionable(inv.TLSSecrets, func(group TLSSecretGroup) Class { return group.Assessment.Class })
	for _, groups := range groupInOrder(secretGroups, func(group TLSSecretGroup) string { return group.Namespace }) {
		sort.SliceStable(groups, func(i, j int) bool {
			return classRank(groups[i].Assessment.Class) > classRank(groups[j].Assessment.Class)
		})
		first := groups[0]
		classes := make([]Class, 0, len(groups))
		keys := make([]map[string]any, 0, len(groups))
		total := 0
		for _, group := range groups {
			classes = append(classes, group.Assessment.Class)
			total += len(group.Secrets)
			keys = append(keys, map[string]any{
				"key":          group.Key.Label(),
				"class":        group.Assessment.Class,
				"secret_count": len(group.Secrets),
				"secrets":      group.Secrets,
			})
		}
		class, severity, score := a.worstSignature(classes, 2.5)
		add(a.finding(findingSpec{
			ID:        fmt.Sprintf("%s:%s", RuleTLSSecrets, first.Namespace),
			RuleID:    RuleTLSSecrets,
			Severity:  severity,
			Score:     score,
			Category:  models.CategoryPrivilegeEscalation,
			Check:     "tlsSecretKey",
			Class:     class,
			Namespace: first.Namespace,
			Resource:  &models.ResourceRef{Kind: "Namespace", Name: first.Namespace},
			Evidence: map[string]any{
				"namespace":    first.Namespace,
				"class":        class,
				"profile":      inv.Profile,
				"secret_count": total,
				"keys":         keys,
			},
			Content: contentTLSSecrets(groups),
		}))
	}

	sort.SliceStable(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	return findings, nil
}

// Scores. A finding keeps Score and Severity in the same bucket (see
// scoring.SeverityForScore): info is below 2, low is 2 to 4, medium is 4 to 7,
// high is 7 to 9.
const (
	scoreInfo           = 1.0
	scoreInterim        = 1.5
	scoreKeyExchange    = 5.0
	scoreKeyExchangeLow = 2.5
	scoreEnforcedKex    = 7.5
	scoreEnforced       = 7.0
)

// keyExchangeSeverity rates the key-exchange finding. A classical key exchange
// is Medium, because recorded traffic is at risk now and a fix exists. An
// endpoint with a hybrid group but without the one the profile needs is Low:
// its key exchange is post-quantum already. Enforce raises both to High,
// because the key exchange is the part of the migration that a cluster owner
// can complete today.
func (a *Analyzer) keyExchangeSeverity(class Class) (models.Severity, float64) {
	switch class {
	case ClassVulnerable, ClassInterim:
		if a.opts.Enforce {
			return models.SeverityHigh, scoreEnforcedKex
		}
		return models.SeverityMedium, scoreKeyExchange
	case ClassBelowProfile:
		if a.opts.Enforce {
			return models.SeverityHigh, scoreEnforcedKex
		}
		return models.SeverityLow, scoreKeyExchangeLow
	default:
		return models.SeverityInfo, scoreInfo
	}
}

// signatureSeverity rates a certificate, token-key or key-type finding. A key
// in the flagged class is Low with the given score, and High under Enforce.
// An interim, below-profile or unknown key is informational, so it is in the
// JSON output and the inventory but under the default severity threshold.
//
// Enforce does not raise a below-profile key. Under the CNSA 2.0 profile an
// ML-DSA-65 key is below the profile, but it is post-quantum, and RSA 3072 is
// not. A gate that failed ML-DSA-65 and passed RSA 3072 would punish the
// migration it is meant to drive.
func (a *Analyzer) signatureSeverity(class Class, vulnerableScore float64) (models.Severity, float64) {
	switch class {
	case ClassVulnerable:
		if a.opts.Enforce {
			return models.SeverityHigh, scoreEnforced
		}
		return models.SeverityLow, vulnerableScore
	case ClassInterim:
		return models.SeverityInfo, scoreInterim
	default:
		return models.SeverityInfo, scoreInfo
	}
}

// worstSignature gives the class, severity and score of a finding that covers
// several keys: those of the key with the highest score. On a tie, the class
// with the higher rank names the finding.
func (a *Analyzer) worstSignature(classes []Class, vulnerableScore float64) (Class, models.Severity, float64) {
	worst, severity, score := ClassPostQuantum, models.SeverityInfo, 0.0
	for _, class := range classes {
		classSeverity, classScore := a.signatureSeverity(class, vulnerableScore)
		if classScore > score || (classScore == score && classRank(class) > classRank(worst)) {
			worst, severity, score = class, classSeverity, classScore
		}
	}
	return worst, severity, score
}

// findingSpec is what one rule hands to the finding builder.
type findingSpec struct {
	ID        string
	RuleID    string
	Severity  models.Severity
	Score     float64
	Category  models.RiskCategory
	Check     string
	Class     Class
	Namespace string
	Resource  *models.ResourceRef
	Evidence  map[string]any
	Content   ruleContent
}

// finding materializes a Finding from a spec.
func (a *Analyzer) finding(spec findingSpec) models.Finding {
	evidence, _ := json.Marshal(spec.Evidence)
	references := make([]string, 0, len(spec.Content.LearnMore))
	for _, ref := range spec.Content.LearnMore {
		references = append(references, ref.URL)
	}
	tags := []string{"module:pqc", "check:" + spec.Check, "pqc:" + string(spec.Class)}
	if a.opts.Enforce {
		tags = append(tags, "pqc:enforced")
	}
	return models.Finding{
		ID:               spec.ID,
		RuleID:           spec.RuleID,
		Severity:         spec.Severity,
		Score:            scoring.Clamp(spec.Score),
		Category:         spec.Category,
		Title:            spec.Content.Title,
		Description:      spec.Content.Description,
		Resource:         spec.Resource,
		Namespace:        spec.Namespace,
		Scope:            spec.Content.Scope,
		Impact:           spec.Content.Impact,
		AttackScenario:   spec.Content.AttackScenario,
		Evidence:         evidence,
		Remediation:      spec.Content.Remediation,
		RemediationSteps: spec.Content.RemediationSteps,
		References:       references,
		LearnMore:        spec.Content.LearnMore,
		MitreTechniques:  spec.Content.MitreTechniques,
		Tags:             tags,
	}
}

// worstTokenKey returns the token signing key with the most urgent class.
func worstTokenKey(keys []TokenKeyItem) (TokenKeyItem, bool) {
	if len(keys) == 0 {
		return TokenKeyItem{}, false
	}
	worst := keys[0]
	for _, key := range keys[1:] {
		if classRank(key.Assessment.Class) > classRank(worst.Assessment.Class) {
			worst = key
		}
	}
	return worst, true
}

// clusterScopedSources returns the sources that are cluster-scoped objects (a
// webhook configuration or an APIService). The handshake chain is a source
// too, but it is not an object a reader can open.
func clusterScopedSources(sources []models.CertificateSource) []models.CertificateSource {
	var out []models.CertificateSource
	for _, source := range sources {
		if source.Kind != "APIServer" && source.Namespace == "" {
			out = append(out, source)
		}
	}
	return out
}

// keepActionable returns the items whose class needs action.
func keepActionable[T any](items []T, class func(T) Class) []T {
	var out []T
	for _, item := range items {
		if class(item).NeedsAction() {
			out = append(out, item)
		}
	}
	return out
}

// groupInOrder splits items into groups by key. The groups keep the order in
// which each key first appears, so the output is stable.
func groupInOrder[T any](items []T, key func(T) string) [][]T {
	index := map[string]int{}
	var groups [][]T
	for _, item := range items {
		k := key(item)
		i, ok := index[k]
		if !ok {
			i = len(groups)
			index[k] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], item)
	}
	return groups
}

// apiGroupForKind returns the API group of the kinds this module points at.
func apiGroupForKind(kind string) string {
	switch kind {
	case "Deployment", "DaemonSet", "StatefulSet":
		return "apps"
	case "Job", "CronJob":
		return "batch"
	case "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration":
		return "admissionregistration.k8s.io"
	case "APIService":
		return "apiregistration.k8s.io"
	default:
		return ""
	}
}

// keySlug renders a key label for use in a finding ID: "ECDSA P-256" becomes
// "ecdsa-p-256".
func keySlug(key models.KeyInfo) string {
	label := strings.ToLower(key.Label())
	label = strings.NewReplacer(" ", "-", "(", "", ")", "").Replace(label)
	return label
}
