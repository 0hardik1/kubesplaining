// The cryptography inventory: every public-key algorithm the snapshot shows,
// with its class from the policy table. The rules turn the entries that need
// action into findings, and the HTML report lists all of them (the accepted
// ones too), so a reader sees the whole picture and not only the gaps.
package pqc

import (
	"sort"
	"strconv"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/cryptoinfo"
	"github.com/0hardik1/kubesplaining/internal/models"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/version"
)

// Inventory is the classified cryptography of one snapshot.
type Inventory struct {
	Profile Profile

	// Endpoint is the observed TLS handshake with the API endpoint. Nil when
	// the snapshot has no handshake observation.
	Endpoint *EndpointItem
	// ServingChain is the certificate chain the API endpoint presented, leaf
	// first.
	ServingChain []CertificateItem
	// TrustAnchors are the unique CA certificates that cluster objects trust.
	TrustAnchors []CertificateItem

	// TokenKeys are the ServiceAccount token signing keys. TokenKeysObserved is
	// false when the snapshot has no JWKS observation.
	TokenKeys         []TokenKeyItem
	TokenKeysObserved bool
	// ServiceAccounts counts the ServiceAccounts in the snapshot, and
	// FederatedServiceAccounts counts those annotated for a cloud IAM role
	// (IRSA, GKE Workload Identity, Azure Workload Identity). Both depend on
	// the token signing key.
	ServiceAccounts          int
	FederatedServiceAccounts int

	// PodCertificates are the podCertificate projected volumes of workloads.
	PodCertificates []PodCertificateItem
	// CertManager groups cert-manager Certificates by issuer and key type.
	CertManager []CertManagerGroup
	// Requests groups CertificateSigningRequests by signer and key type.
	Requests []RequestGroup
	// TLSSecrets groups the leaf certificates of TLS Secrets by namespace and
	// key type. Empty unless the operator opted in.
	TLSSecrets          []TLSSecretGroup
	TLSSecretsInspected bool

	// Versions is the control-plane and kubelet version context that the
	// remediation text uses.
	Versions VersionContext
}

// Empty reports whether the snapshot showed no cryptography at all, so the
// report can hide the tab.
func (inv Inventory) Empty() bool {
	return inv.Endpoint == nil &&
		len(inv.ServingChain) == 0 &&
		len(inv.TrustAnchors) == 0 &&
		len(inv.TokenKeys) == 0 &&
		len(inv.PodCertificates) == 0 &&
		len(inv.CertManager) == 0 &&
		len(inv.Requests) == 0 &&
		len(inv.TLSSecrets) == 0
}

// EndpointItem is the observed key exchange of the API endpoint.
type EndpointItem struct {
	TLSVersion    string
	CipherSuite   string
	Group         string
	OfferedGroups []string
	// MLKEM1024Probed is true when the snapshot has the second handshake,
	// which offered only the ML-KEM-1024 hybrid. MLKEM1024Supported is its
	// result.
	MLKEM1024Probed    bool
	MLKEM1024Supported bool
	Assessment         Assessment
}

// CertificateItem is one certificate and the class of its public key.
type CertificateItem struct {
	Certificate models.CertificateSummary
	// Position is "leaf", "intermediate" or "root" for a serving-chain entry,
	// and empty for a trust anchor.
	Position   string
	Assessment Assessment
}

// TokenKeyItem is one ServiceAccount token signing key.
type TokenKeyItem struct {
	Key        models.TokenSigningKey
	Assessment Assessment
}

// PodCertificateItem is one podCertificate projection of a workload.
type PodCertificateItem struct {
	WorkloadKind string
	Namespace    string
	Name         string
	Volume       string
	// VolumeIndex and SourceIndex locate the projection in the pod spec, so the
	// remediation hint can address it with a JSON patch.
	VolumeIndex int
	SourceIndex int
	SignerName  string
	KeyType     string
	Key         models.KeyInfo
	Assessment  Assessment
}

// CertManagerGroup is the set of cert-manager Certificates that ask one issuer
// for one key type.
type CertManagerGroup struct {
	IssuerKind string
	// IssuerNamespace is set for a namespaced Issuer and empty for a
	// ClusterIssuer.
	IssuerNamespace string
	IssuerName      string
	Key             models.KeyInfo
	Assessment      Assessment
	Certificates    []CertManagerRef
}

// CertManagerRef names one cert-manager Certificate in a group.
type CertManagerRef struct {
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	SecretName string `json:"secret_name,omitempty"`
	// Defaulted is true when the Certificate does not set
	// spec.privateKey.algorithm, so the key type is the cert-manager default.
	Defaulted bool `json:"defaulted,omitempty"`
	IsCA      bool `json:"is_ca,omitempty"`
}

// RequestGroup is the set of CertificateSigningRequests sent to one signer
// with one key type.
type RequestGroup struct {
	SignerName string
	Key        models.KeyInfo
	Assessment Assessment
	Requests   []string
	// KubeletSigner is true for the two signers whose requests the kubelet
	// writes. The kubelet chooses the key type there, not the operator.
	KubeletSigner bool
}

// TLSSecretGroup is the set of TLS Secrets in one namespace whose leaf
// certificate has one key type.
type TLSSecretGroup struct {
	Namespace  string
	Key        models.KeyInfo
	Assessment Assessment
	Secrets    []string
}

// VersionContext is what the snapshot says about component versions. Version
// facts are not findings on their own; they explain a finding and shape its
// remediation.
type VersionContext struct {
	ClusterVersion string
	GoVersion      string
	// ControlPlaneKnown is false when the cluster version did not parse.
	ControlPlaneKnown bool
	// ControlPlaneHybridCapable is true when the control plane is v1.33 or
	// later: built with Go 1.24 or later, which negotiates X25519MLKEM768 by
	// default.
	ControlPlaneHybridCapable bool
	NodeCount                 int
	// NodesBelowHybrid names the nodes whose kubelet is older than v1.33.
	NodesBelowHybrid []string
}

// hybridMinor is the first Kubernetes minor version built with a Go toolchain
// (1.24) that negotiates the X25519MLKEM768 hybrid group by default.
const hybridMinor = 33

// kubeletSigners are the built-in signers whose requests the kubelet writes.
var kubeletSigners = map[string]bool{
	"kubernetes.io/kube-apiserver-client-kubelet": true,
	"kubernetes.io/kubelet-serving":               true,
}

// cloudIdentityAnnotations mark a ServiceAccount as federated to a cloud IAM
// identity. The cloud provider accepts the ServiceAccount token as proof, so
// the token signing key is also the trust root of the cloud role.
var cloudIdentityAnnotations = []string{
	"eks.amazonaws.com/role-arn",
	"iam.gke.io/gcp-service-account",
	"azure.workload.identity/client-id",
}

// BuildInventory classifies the cryptography in a snapshot.
func BuildInventory(snapshot models.Snapshot, profile Profile) Inventory {
	if profile == "" {
		profile = ProfileNIST
	}
	inv := Inventory{
		Profile:             profile,
		TokenKeysObserved:   snapshot.Crypto.ServiceAccountKeysObserved || len(snapshot.Crypto.ServiceAccountKeys) > 0,
		TLSSecretsInspected: snapshot.Crypto.TLSSecretsInspected,
		Versions:            versionContext(snapshot),
		ServiceAccounts:     len(snapshot.Resources.ServiceAccounts),
	}

	anchors := cryptoinfo.NewIndex()
	leaves := map[string]models.CertificateSummary{}

	if observed := snapshot.Crypto.APIServerTLS; observed != nil {
		inv.Endpoint = endpointItem(profile, *observed)
		for i, cert := range observed.Chain {
			position := "intermediate"
			switch {
			case i == 0:
				position = "leaf"
			case i == len(observed.Chain)-1 && cert.SelfSigned:
				position = "root"
			}
			inv.ServingChain = append(inv.ServingChain, CertificateItem{
				Certificate: cert,
				Position:    position,
				Assessment:  profile.AssessKey(cert.Key),
			})
			if i > 0 {
				anchors.Add(cert, models.CertificateSource{
					Kind:  "APIServer",
					Name:  "kube-apiserver",
					Field: "serving chain " + position,
					Role:  models.CertRoleTrustAnchor,
				})
			}
		}
	}

	for _, cert := range snapshot.Crypto.Certificates {
		for _, source := range cert.Sources {
			if source.Role == models.CertRoleLeaf {
				entry, ok := leaves[cert.Fingerprint]
				if !ok {
					entry = cert
					entry.Sources = nil
				}
				entry.Sources = append(entry.Sources, source)
				leaves[cert.Fingerprint] = entry
				continue
			}
			anchors.Add(cert, source)
		}
	}

	// Webhook CA bundles are in the snapshot as bytes, so they are read here.
	// This also covers manifests and snapshots made before the collector kept
	// certificate summaries.
	for _, cfg := range snapshot.Resources.ValidatingWebhookConfigs {
		for i, webhook := range cfg.Webhooks {
			addWebhookBundle(anchors, "ValidatingWebhookConfiguration", cfg.Name, i, webhook.ClientConfig)
		}
	}
	for _, cfg := range snapshot.Resources.MutatingWebhookConfigs {
		for i, webhook := range cfg.Webhooks {
			addWebhookBundle(anchors, "MutatingWebhookConfiguration", cfg.Name, i, webhook.ClientConfig)
		}
	}

	for _, cert := range anchors.List() {
		inv.TrustAnchors = append(inv.TrustAnchors, CertificateItem{
			Certificate: cert,
			Assessment:  profile.AssessKey(cert.Key),
		})
	}
	sortCertificateItems(inv.TrustAnchors)

	for _, key := range snapshot.Crypto.ServiceAccountKeys {
		inv.TokenKeys = append(inv.TokenKeys, TokenKeyItem{Key: key, Assessment: profile.AssessKey(key.Key)})
	}
	for _, sa := range snapshot.Resources.ServiceAccounts {
		for _, annotation := range cloudIdentityAnnotations {
			if sa.Annotations[annotation] != "" {
				inv.FederatedServiceAccounts++
				break
			}
		}
	}

	inv.PodCertificates = podCertificateItems(snapshot, profile)
	inv.CertManager = certManagerGroups(snapshot.Resources.CertManagerCertificates, profile)
	inv.Requests = requestGroups(snapshot.Resources.CertificateSigningRequests, profile)
	inv.TLSSecrets = tlsSecretGroups(leaves, profile)
	return inv
}

// endpointItem classifies the observed handshakes.
//
// Two cases need more than the name of the negotiated group:
//
//   - A connection below TLS 1.3 cannot use a hybrid group at all, so it is
//     flagged whatever group it used.
//   - Under the CNSA 2.0 profile, an ML-KEM-768 hybrid in the first handshake
//     does not show that the endpoint lacks ML-KEM-1024. A Go server picks
//     X25519MLKEM768 whenever the client offers it. The second handshake,
//     which offered only the ML-KEM-1024 hybrid, decides.
func endpointItem(profile Profile, observed models.TLSObservation) *EndpointItem {
	item := &EndpointItem{
		TLSVersion:         observed.Version,
		CipherSuite:        observed.CipherSuite,
		Group:              observed.KeyExchangeGroup,
		OfferedGroups:      observed.OfferedGroups,
		MLKEM1024Probed:    observed.MLKEM1024Probed,
		MLKEM1024Supported: ProfileCNSA2.AssessGroup(observed.MLKEM1024Group).Class == ClassPostQuantum,
		Assessment:         profile.AssessGroup(observed.KeyExchangeGroup),
	}
	switch {
	case observed.Version != "" && observed.Version != "TLS 1.3":
		if item.Assessment.Class != ClassVulnerable {
			item.Assessment = Assessment{
				Class:  ClassVulnerable,
				Reason: "The connection used " + observed.Version + ". The post-quantum hybrid groups exist only in TLS 1.3, so this connection has a classical key exchange.",
			}
		}
	case item.Assessment.Class == ClassBelowProfile && item.MLKEM1024Supported:
		item.Assessment = Assessment{
			Class:  ClassPostQuantum,
			Reason: "The endpoint negotiates `" + observed.MLKEM1024Group + "` (ML-KEM-1024) with a client that offers only that group. It chose `" + observed.KeyExchangeGroup + "` in the first handshake because the server prefers that group when the client also offers it. A client that needs ML-KEM-1024 must leave the ML-KEM-768 groups out of its offer.",
		}
	case item.Assessment.Class == ClassBelowProfile && observed.MLKEM1024Probed:
		item.Assessment = Assessment{
			Class:  ClassBelowProfile,
			Reason: "The endpoint negotiates `" + observed.KeyExchangeGroup + "` (ML-KEM-768), and it refused a handshake that offered only `SecP384r1MLKEM1024`. It has no ML-KEM-1024 group, which the CNSA 2.0 profile needs.",
		}
	case item.Assessment.Class == ClassBelowProfile:
		item.Assessment = Assessment{
			Class:  ClassUnknown,
			Reason: "The endpoint negotiates `" + observed.KeyExchangeGroup + "` (ML-KEM-768). The snapshot has no handshake that offered only the ML-KEM-1024 hybrid (an older snapshot, or a scan through an HTTPS proxy), so kubesplaining cannot say whether the endpoint has the group that the CNSA 2.0 profile needs.",
		}
	}
	return item
}

// addWebhookBundle adds the certificates of one webhook clientConfig.caBundle.
func addWebhookBundle(index *cryptoinfo.Index, kind, name string, webhookIndex int, clientConfig admissionregistrationv1.WebhookClientConfig) {
	if len(clientConfig.CABundle) == 0 {
		return
	}
	index.AddPEM(clientConfig.CABundle, models.CertificateSource{
		Kind:  kind,
		Name:  name,
		Field: "webhooks[" + strconv.Itoa(webhookIndex) + "].clientConfig.caBundle",
		Role:  models.CertRoleTrustAnchor,
	}, false)
}

// podTemplate is one pod spec and the workload that owns it.
type podTemplate struct {
	Kind      string
	Namespace string
	Name      string
	Spec      corev1.PodSpec
}

// podTemplates returns the pod spec of every workload. A Pod that a controller
// owns is skipped: its spec comes from the controller, which is listed itself.
func podTemplates(snapshot models.Snapshot) []podTemplate {
	var out []podTemplate
	for _, pod := range snapshot.Resources.Pods {
		if metav1.GetControllerOf(&pod) != nil {
			continue
		}
		out = append(out, podTemplate{"Pod", pod.Namespace, pod.Name, pod.Spec})
	}
	for _, item := range snapshot.Resources.Deployments {
		out = append(out, podTemplate{"Deployment", item.Namespace, item.Name, item.Spec.Template.Spec})
	}
	for _, item := range snapshot.Resources.DaemonSets {
		out = append(out, podTemplate{"DaemonSet", item.Namespace, item.Name, item.Spec.Template.Spec})
	}
	for _, item := range snapshot.Resources.StatefulSets {
		out = append(out, podTemplate{"StatefulSet", item.Namespace, item.Name, item.Spec.Template.Spec})
	}
	for _, item := range snapshot.Resources.Jobs {
		if metav1.GetControllerOf(&item) != nil {
			continue
		}
		out = append(out, podTemplate{"Job", item.Namespace, item.Name, item.Spec.Template.Spec})
	}
	for _, item := range snapshot.Resources.CronJobs {
		out = append(out, podTemplate{"CronJob", item.Namespace, item.Name, item.Spec.JobTemplate.Spec.Template.Spec})
	}
	return out
}

// podCertificateItems finds every podCertificate projected volume source. A
// pod certificate is a pod identity: the kubelet makes a key pair of the
// requested type and a signer issues a short-lived certificate for it.
func podCertificateItems(snapshot models.Snapshot, profile Profile) []PodCertificateItem {
	var items []PodCertificateItem
	for _, template := range podTemplates(snapshot) {
		for volumeIndex, volume := range template.Spec.Volumes {
			if volume.Projected == nil {
				continue
			}
			for sourceIndex, source := range volume.Projected.Sources {
				if source.PodCertificate == nil {
					continue
				}
				key := KeyFromPodCertificateType(source.PodCertificate.KeyType)
				items = append(items, PodCertificateItem{
					WorkloadKind: template.Kind,
					Namespace:    template.Namespace,
					Name:         template.Name,
					Volume:       volume.Name,
					VolumeIndex:  volumeIndex,
					SourceIndex:  sourceIndex,
					SignerName:   source.PodCertificate.SignerName,
					KeyType:      source.PodCertificate.KeyType,
					Key:          key,
					Assessment:   profile.AssessKey(key),
				})
			}
		}
	}
	sort.SliceStable(items, func(a, b int) bool {
		x, y := items[a], items[b]
		if x.Namespace != y.Namespace {
			return x.Namespace < y.Namespace
		}
		if x.WorkloadKind != y.WorkloadKind {
			return x.WorkloadKind < y.WorkloadKind
		}
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		return x.Volume < y.Volume
	})
	return items
}

// PodSpecPath returns the JSON pointer of the pod spec inside a workload of
// the given kind.
func PodSpecPath(kind string) string {
	switch kind {
	case "Pod":
		return "/spec"
	case "CronJob":
		return "/spec/jobTemplate/spec/template/spec"
	default:
		return "/spec/template/spec"
	}
}

// certManagerGroups groups cert-manager Certificates by issuer and key type.
func certManagerGroups(certificates []models.CertManagerCertificate, profile Profile) []CertManagerGroup {
	type groupKey struct {
		kind, namespace, name, label string
	}
	groups := map[groupKey]*CertManagerGroup{}
	for _, cert := range certificates {
		issuerKind := cert.IssuerKind
		if issuerKind == "" {
			issuerKind = "Issuer"
		}
		issuerNamespace := ""
		if issuerKind == "Issuer" {
			issuerNamespace = cert.Namespace
		}
		key := KeyFromCertManager(cert.KeyAlgorithm, cert.KeySize)
		id := groupKey{issuerKind, issuerNamespace, cert.IssuerName, key.Label()}
		group, ok := groups[id]
		if !ok {
			group = &CertManagerGroup{
				IssuerKind:      issuerKind,
				IssuerNamespace: issuerNamespace,
				IssuerName:      cert.IssuerName,
				Key:             key,
				Assessment:      profile.AssessKey(key),
			}
			groups[id] = group
		}
		group.Certificates = append(group.Certificates, CertManagerRef{
			Namespace:  cert.Namespace,
			Name:       cert.Name,
			SecretName: cert.SecretName,
			Defaulted:  strings.TrimSpace(cert.KeyAlgorithm) == "",
			IsCA:       cert.IsCA,
		})
	}

	out := make([]CertManagerGroup, 0, len(groups))
	for _, group := range groups {
		sort.Slice(group.Certificates, func(a, b int) bool {
			x, y := group.Certificates[a], group.Certificates[b]
			if x.Namespace != y.Namespace {
				return x.Namespace < y.Namespace
			}
			return x.Name < y.Name
		})
		out = append(out, *group)
	}
	sort.Slice(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.IssuerKind != y.IssuerKind {
			return x.IssuerKind < y.IssuerKind
		}
		if x.IssuerNamespace != y.IssuerNamespace {
			return x.IssuerNamespace < y.IssuerNamespace
		}
		if x.IssuerName != y.IssuerName {
			return x.IssuerName < y.IssuerName
		}
		return x.Key.Label() < y.Key.Label()
	})
	return out
}

// requestGroups groups CertificateSigningRequests by signer and key type. A
// request that was denied or failed produced no certificate and is skipped.
func requestGroups(requests []models.CSR, profile Profile) []RequestGroup {
	type groupKey struct{ signer, label string }
	groups := map[groupKey]*RequestGroup{}
	for _, csr := range requests {
		if csr.RequestKey == nil || requestRefused(csr) {
			continue
		}
		id := groupKey{csr.SignerName, csr.RequestKey.Label()}
		group, ok := groups[id]
		if !ok {
			group = &RequestGroup{
				SignerName:    csr.SignerName,
				Key:           *csr.RequestKey,
				Assessment:    profile.AssessKey(*csr.RequestKey),
				KubeletSigner: kubeletSigners[csr.SignerName],
			}
			groups[id] = group
		}
		group.Requests = append(group.Requests, csr.Name)
	}
	out := make([]RequestGroup, 0, len(groups))
	for _, group := range groups {
		sort.Strings(group.Requests)
		out = append(out, *group)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].SignerName != out[b].SignerName {
			return out[a].SignerName < out[b].SignerName
		}
		return out[a].Key.Label() < out[b].Key.Label()
	})
	return out
}

// requestRefused reports whether a CSR carries a Denied or Failed condition.
func requestRefused(csr models.CSR) bool {
	for _, condition := range csr.Conditions {
		if (condition.Type == "Denied" || condition.Type == "Failed") && (condition.Status == "" || condition.Status == "True") {
			return true
		}
	}
	return false
}

// tlsSecretGroups groups the leaf certificates of TLS Secrets by namespace and
// key type.
func tlsSecretGroups(leaves map[string]models.CertificateSummary, profile Profile) []TLSSecretGroup {
	type groupKey struct{ namespace, label string }
	groups := map[groupKey]*TLSSecretGroup{}
	for _, cert := range leaves {
		for _, source := range cert.Sources {
			if source.Kind != "Secret" {
				continue
			}
			id := groupKey{source.Namespace, cert.Key.Label()}
			group, ok := groups[id]
			if !ok {
				group = &TLSSecretGroup{Namespace: source.Namespace, Key: cert.Key, Assessment: profile.AssessKey(cert.Key)}
				groups[id] = group
			}
			group.Secrets = append(group.Secrets, source.Name)
		}
	}
	out := make([]TLSSecretGroup, 0, len(groups))
	for _, group := range groups {
		sort.Strings(group.Secrets)
		out = append(out, *group)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Namespace != out[b].Namespace {
			return out[a].Namespace < out[b].Namespace
		}
		return out[a].Key.Label() < out[b].Key.Label()
	})
	return out
}

// versionContext reads the control-plane and kubelet versions.
func versionContext(snapshot models.Snapshot) VersionContext {
	ctx := VersionContext{
		ClusterVersion: snapshot.Metadata.ClusterVersion,
		GoVersion:      snapshot.Metadata.APIServerGoVersion,
		NodeCount:      len(snapshot.Resources.Nodes),
	}
	if minor, ok := minorVersion(snapshot.Metadata.ClusterVersion); ok {
		ctx.ControlPlaneKnown = true
		ctx.ControlPlaneHybridCapable = minor >= hybridMinor
	}
	for _, node := range snapshot.Resources.Nodes {
		if minor, ok := minorVersion(node.Status.NodeInfo.KubeletVersion); ok && minor < hybridMinor {
			ctx.NodesBelowHybrid = append(ctx.NodesBelowHybrid, node.Name)
		}
	}
	sort.Strings(ctx.NodesBelowHybrid)
	return ctx
}

// minorVersion reads the minor number of a Kubernetes version such as
// "v1.33.1" or "v1.31.4-eks-1a2b3c". Only major version 1 is understood.
func minorVersion(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	parsed, err := version.ParseGeneric(text)
	if err != nil || parsed.Major() != 1 {
		return 0, false
	}
	return int(parsed.Minor()), true
}

// sortCertificateItems orders trust anchors by urgency, then by where they
// were first seen, so the most pressing certificate is first in the report.
func sortCertificateItems(items []CertificateItem) {
	sort.SliceStable(items, func(a, b int) bool {
		x, y := items[a], items[b]
		if classRank(x.Assessment.Class) != classRank(y.Assessment.Class) {
			return classRank(x.Assessment.Class) > classRank(y.Assessment.Class)
		}
		if len(x.Certificate.Sources) != len(y.Certificate.Sources) {
			return len(x.Certificate.Sources) > len(y.Certificate.Sources)
		}
		return x.Certificate.Fingerprint < y.Certificate.Fingerprint
	})
}
