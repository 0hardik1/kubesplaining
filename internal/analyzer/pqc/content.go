// Finding text for the pqc rules. Each builder takes the inventory entry a
// rule fired on and returns the title, the description, an attacker
// walkthrough, ordered remediation steps and references.
//
// Two ideas shape the text. First, a key exchange and a signature fail in
// different ways. Recorded traffic can be decrypted years later, so a classical
// key exchange is a risk today. A signature key must be broken while it is
// still trusted, so a classical certificate is a planning item, not an
// emergency. Second, the text says what can be fixed now and what waits for an
// upstream release, with the versions of this cluster filled in.
package pqc

import (
	"fmt"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/models"
)

// ruleContent bundles every enriched field a rule emits beyond the IDs.
type ruleContent struct {
	Title            string
	Scope            models.Scope
	Description      string
	Impact           string
	AttackScenario   []string
	Remediation      string
	RemediationSteps []string
	LearnMore        []models.Reference
	MitreTechniques  []models.MitreTechnique
}

var (
	mitreT1040 = models.MitreTechnique{ID: "T1040", Name: "Network Sniffing", URL: "https://attack.mitre.org/techniques/T1040/"}
	mitreT1557 = models.MitreTechnique{ID: "T1557", Name: "Adversary-in-the-Middle", URL: "https://attack.mitre.org/techniques/T1557/"}
	mitreT1606 = models.MitreTechnique{ID: "T1606", Name: "Forge Web Credentials", URL: "https://attack.mitre.org/techniques/T1606/"}
	mitreT1649 = models.MitreTechnique{ID: "T1649", Name: "Steal or Forge Authentication Certificates", URL: "https://attack.mitre.org/techniques/T1649/"}
)

var (
	refPQCDoc = models.Reference{
		Title: "kubesplaining: post-quantum readiness (policy table, sources, limits)",
		URL:   "https://github.com/0hardik1/kubesplaining/blob/main/docs/pqc.md",
	}
	refNISTPQC = models.Reference{
		Title: "NIST: post-quantum cryptography standards (FIPS 203, 204, 205)",
		URL:   "https://csrc.nist.gov/projects/post-quantum-cryptography",
	}
	refGovStatement = models.Reference{
		Title: "ONCD, NSA and CISA: joint statement on recent advances in cryptographic capabilities (December 2026)",
		URL:   "https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities",
	}
	refIndustryStatement = models.Reference{
		Title: "Joint industry statement on the transition to post-quantum cryptography (December 2026)",
		URL:   "https://www.anthropic.com/news/joint-statement-post-quantum-cryptography",
	}
	refKubernetesPQC = models.Reference{
		Title: "Kubernetes blog: Post-Quantum Cryptography in Kubernetes (hybrid key exchange from v1.33)",
		URL:   "https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/",
	}
	refKubernetesMLDSA = models.Reference{
		Title: "Kubernetes: umbrella issue for ML-DSA support (kubernetes/kubernetes#141838)",
		URL:   "https://github.com/kubernetes/kubernetes/issues/141838",
	}
	refKubeadmCerts = models.Reference{
		Title: "Kubernetes: certificate management with kubeadm",
		URL:   "https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-certs/",
	}
	refCertManagerMLDSA = models.Reference{
		Title: "cert-manager: design for ML-DSA private keys",
		URL:   "https://github.com/cert-manager/cert-manager/blob/master/design/20261007.mldsa-private-keys.md",
	}
	refIssuerDiscovery = models.Reference{
		Title: "Kubernetes: ServiceAccount issuer discovery (the JWKS endpoint)",
		URL:   "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#service-account-issuer-discovery",
	}
	refPodCertificate = models.Reference{
		Title: "Kubernetes: podCertificate projected volumes",
		URL:   "https://kubernetes.io/docs/concepts/storage/projected-volumes/#podcertificate",
	}
	refCSR = models.Reference{
		Title: "Kubernetes: Certificate Signing Requests",
		URL:   "https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/",
	}
)

// signatureTiming is the paragraph every certificate and token rule shares. It
// keeps the urgency honest.
const signatureTiming = "A signature key is not like a key exchange. Recorded traffic can be decrypted later, but a signature must be forged while the key is still trusted, and no public attack does that today. " +
	"The work now is to know where these keys are, to plan their replacement, and to make sure that the replacement is possible before it becomes urgent."

// classNoun names the class of a key inside a sentence.
func classNoun(class Class) string {
	switch class {
	case ClassVulnerable:
		return "a classical algorithm that the current guidance says to find and replace"
	case ClassInterim:
		return "a classical algorithm at interim strength"
	case ClassBelowProfile:
		return "a post-quantum algorithm below the selected profile"
	case ClassUnknown:
		return "an algorithm that kubesplaining does not recognize"
	default:
		return "a post-quantum algorithm"
	}
}

// versionLine describes the control plane in one sentence, for remediation
// steps that depend on the Kubernetes version.
func versionLine(v VersionContext) string {
	switch {
	case v.ClusterVersion == "":
		return "The snapshot does not record the control-plane version."
	case v.GoVersion != "":
		return fmt.Sprintf("This control plane reports `%s`, built with `%s`.", v.ClusterVersion, v.GoVersion)
	default:
		return fmt.Sprintf("This control plane reports `%s`.", v.ClusterVersion)
	}
}

// previewList renders up to limit names as inline code, with a count of the
// rest, so a long list does not flood the text.
func previewList(names []string, limit int) string {
	if len(names) == 0 {
		return ""
	}
	shown := names
	if len(shown) > limit {
		shown = shown[:limit]
	}
	quoted := make([]string, 0, len(shown))
	for _, name := range shown {
		quoted = append(quoted, "`"+name+"`")
	}
	text := strings.Join(quoted, ", ")
	if rest := len(names) - len(shown); rest > 0 {
		text += fmt.Sprintf(" and %d more", rest)
	}
	return text
}

// joinCode renders labels as inline code in a sentence: "`a`", "`a` and `b`",
// "`a`, `b` and `c`".
func joinCode(labels []string) string {
	quoted := make([]string, 0, len(labels))
	for _, label := range labels {
		quoted = append(quoted, "`"+label+"`")
	}
	switch len(quoted) {
	case 0:
		return ""
	case 1:
		return quoted[0]
	default:
		return strings.Join(quoted[:len(quoted)-1], ", ") + " and " + quoted[len(quoted)-1]
	}
}

// plural picks the singular or plural form for a count.
func plural(count int, singular, pluralForm string) string {
	if count == 1 {
		return singular
	}
	return pluralForm
}

// controlPlaneSignatureSteps are the remediation steps for keys that the
// Kubernetes control plane owns: the serving certificate, the cluster CAs and
// the token signing key. What is possible depends on the Kubernetes version,
// so the cluster version is part of the text.
func controlPlaneSignatureSteps(v VersionContext) []string {
	return []string{
		"Find out what your Kubernetes version can do. kubeadm accepts `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` for `ClusterConfiguration.encryptionAlgorithm` from v1.38, and its release note warns that kube-apiserver and etcd support can arrive later. Upstream progress is tracked in kubernetes/kubernetes#141838. " + versionLine(v),
		"Until a post-quantum option works on your platform, plan a move to an interim classical key: RSA 3072 or more, or ECDSA P-384. On kubeadm, `ClusterConfiguration.encryptionAlgorithm` sets the key type of new certificates; the kubeadm certificate guide covers renewal and CA rotation.",
		"On a managed service (EKS, GKE, AKS) the provider owns these keys and you cannot change them. Ask the provider for its post-quantum plan and record the dependency.",
		"Practice the rotation on a test cluster. A new CA or signing key means new certificates or tokens for everything under it and a new trust bundle for every client. Measure how long that takes now, so the real migration is routine.",
	}
}

// contentKeyExchange builds KUBE-PQC-KEX-001: the API endpoint negotiated a
// key exchange that is not post-quantum.
func contentKeyExchange(item EndpointItem, v VersionContext, profile Profile) ruleContent {
	group := item.Group
	if group == "" {
		group = "unknown"
	}

	const offered = "three post-quantum hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and four classical groups"
	title := fmt.Sprintf("The API endpoint negotiated a classical key exchange (`%s`, %s)", group, item.TLSVersion)
	lead := fmt.Sprintf("kubesplaining made a TLS handshake with the API endpoint and offered %s. The endpoint chose `%s` over %s.", offered, group, item.TLSVersion)
	remediation := "Get the API endpoint to negotiate a post-quantum hybrid group (`X25519MLKEM768`) for every client."
	switch item.Assessment.Class {
	case ClassBelowProfile:
		title = fmt.Sprintf("The API endpoint has no ML-KEM-1024 key exchange (it negotiated `%s`)", group)
		lead = fmt.Sprintf("kubesplaining made two TLS handshakes with the API endpoint. In the first it offered %s, and the endpoint chose the hybrid group `%s`. That group is post-quantum, but it uses ML-KEM-768. In the second handshake kubesplaining offered only `SecP384r1MLKEM1024`, and the endpoint refused it. The %s profile needs ML-KEM-1024.", offered, group, profile.Label())
		remediation = "Get the API endpoint to support the `SecP384r1MLKEM1024` hybrid group, and make the clients that need ML-KEM-1024 offer only that group."
	case ClassUnknown:
		title = fmt.Sprintf("The key exchange of the API endpoint could not be classified (`%s`, %s)", group, item.TLSVersion)
		remediation = "Collect the snapshot again with a current kubesplaining and a direct connection to the API endpoint, so the handshake result is complete."
	}

	// The reason of the policy table follows the lead, except where the lead
	// already says the same thing.
	reason := item.Assessment.Reason + "\n\n"
	if item.Assessment.Class == ClassBelowProfile {
		reason = ""
	}

	steps := []string{}
	switch {
	case item.TLSVersion != "" && item.TLSVersion != "TLS 1.3":
		steps = append(steps, "Allow TLS 1.3 on the endpoint. The hybrid groups exist only in TLS 1.3. Check `--tls-min-version` and `--tls-cipher-suites` on kube-apiserver and the TLS policy of any load balancer in front of it.")
	case item.Assessment.Class == ClassBelowProfile:
		steps = append(steps,
			fmt.Sprintf("Run the control plane on a Kubernetes release that is built with Go 1.26 or later. Go has the `SecP384r1MLKEM1024` group from version 1.26, and Kubernetes has no flag for key-exchange groups: the API server offers what its Go version has. %s If a load balancer or proxy terminates TLS in front of the API server, enable the group there.", versionLine(v)),
			"Make the clients that need ML-KEM-1024 offer only `SecP384r1MLKEM1024`. A server that has both groups still picks `X25519MLKEM768` when the client offers it, whatever the client order. client-go v0.37 has no setting for the group list, so `kubectl` and controllers get `X25519MLKEM768` when they are built with a current Go.",
			"If your policy accepts ML-KEM-768 for this connection until the clients can be configured, record the exception and scan with `--pqc-profile nist`.",
		)
	case item.Assessment.Class == ClassUnknown:
		steps = append(steps, item.Assessment.Reason)
	case v.ControlPlaneKnown && !v.ControlPlaneHybridCapable:
		steps = append(steps, fmt.Sprintf("Upgrade the control plane to Kubernetes v1.33 or later. %s Kubernetes v1.33 is the first release built with Go 1.24, which negotiates `X25519MLKEM768` by default. An older API server has no hybrid group to offer, and the connection falls back to a classical group without a warning.", versionLine(v)))
	case v.ControlPlaneKnown:
		steps = append(steps, fmt.Sprintf("%s That version supports `X25519MLKEM768`, so something between the scanner and the API server limits the groups. Look for a load balancer or proxy that terminates TLS, a FIPS build of the control plane, or `GODEBUG=tlsmlkem=0` in the kube-apiserver environment, and enable the hybrid group there.", versionLine(v)))
	default:
		steps = append(steps, "Run the control plane on Kubernetes v1.33 or later (built with Go 1.24 or later), which negotiates `X25519MLKEM768` by default, and check that no load balancer or proxy in front of the API server limits the TLS groups.")
	}
	if count := len(v.NodesBelowHybrid); count > 0 {
		steps = append(steps, fmt.Sprintf("Upgrade the %d of %d %s whose kubelet is older than v1.33 (%s). This scan measured only the connection from the scanner. A kubelet built with Go 1.23 or earlier cannot negotiate `X25519MLKEM768`, so its own connection to the API server is classical even after the control plane is fixed.", count, v.NodeCount, plural(v.NodeCount, "node", "nodes"), previewList(v.NodesBelowHybrid, 5)))
	}
	steps = append(steps,
		"Keep clients current too. `kubectl`, controllers and CI tools need Go 1.24 or later to offer the hybrid group. An old client and a new server fall back to a classical group.",
		"Verify the result: run this scan again, or run `openssl s_client -connect <api-server>:443` with OpenSSL 3.5 or later and read the `Negotiated TLS1.3 group` line.",
	)

	return ruleContent{
		Title: title,
		Scope: models.Scope{
			Level:  models.ScopeCluster,
			Detail: "Cluster-wide: every client of the API endpoint that takes the same network path gets the same key exchange",
		},
		Description: lead + "\n\n" + reason +
			"The key exchange protects the session keys of the connection. An attacker who records this traffic today can keep it and decrypt it later, when a quantum computer or a new attack breaks the key exchange. The risk therefore starts now, not on the day such a computer exists. This is the one part of the post-quantum migration that Kubernetes can already do, and it needs no certificate change.",
		Impact: "Recorded API traffic (Secrets, ServiceAccount tokens, kubeconfig credentials) can be decrypted later by whoever breaks the classical key exchange.",
		AttackScenario: []string{
			"The attacker gets a copy of the traffic between clients and the API endpoint: a network tap, a compromised router, or a traffic mirror in the cloud account.",
			"The attacker stores the recorded TLS sessions. Nothing is broken yet, and nothing in the cluster shows that the recording happened.",
			"Later, a quantum computer or a new classical attack recovers the session keys from the recorded key exchange.",
			"The attacker decrypts the stored sessions and reads what crossed the connection: Secret values returned by the API, bearer tokens, and every object that was read or written.",
		},
		Remediation:      remediation,
		RemediationSteps: steps,
		LearnMore:        []models.Reference{refKubernetesPQC, refNISTPQC, refGovStatement, refIndustryStatement, refPQCDoc},
		MitreTechniques:  []models.MitreTechnique{mitreT1040, mitreT1557},
	}
}

// contentServingCertificate builds KUBE-PQC-CERT-001: the API server serving
// certificate.
func contentServingCertificate(leaf CertificateItem, chain []CertificateItem, v VersionContext) ruleContent {
	label := leaf.Certificate.Key.Label()
	chainText := make([]string, 0, len(chain))
	for _, entry := range chain {
		chainText = append(chainText, fmt.Sprintf("%s `%s`", entry.Position, entry.Certificate.Key.Label()))
	}

	return ruleContent{
		Title: fmt.Sprintf("The API server serving certificate uses `%s`", label),
		Scope: models.Scope{
			Level:  models.ScopeCluster,
			Detail: "Cluster-wide: every client uses this certificate to check that it talks to the real API server",
		},
		Description: fmt.Sprintf("The API endpoint presented a serving certificate with a `%s` key, signed with `%s`. The chain is: %s. This key is %s.\n\n", label, leaf.Certificate.SignatureAlgorithm, strings.Join(chainText, ", "), classNoun(leaf.Assessment.Class)) +
			leaf.Assessment.Reason + "\n\n" +
			signatureTiming,
		Impact: "Whoever can derive the private key from this public certificate can impersonate the API server to every client that trusts the chain.",
		AttackScenario: []string{
			"The attacker reads the serving certificate. It is public: the API server sends it to every client that connects.",
			"With a quantum computer, the attacker derives the private key from the public key in the certificate.",
			"The attacker answers API connections in place of the real server (for example from a position on the network path) and presents the real certificate with the derived key.",
			"Clients accept the connection and send their credentials: bearer tokens, client certificates and the requests themselves.",
		},
		Remediation:      "Plan the move of the control-plane certificates to ML-DSA, and use an interim classical key (RSA 3072 or more, ECDSA P-384) until your platform supports it.",
		RemediationSteps: controlPlaneSignatureSteps(v),
		LearnMore:        []models.Reference{refKubernetesMLDSA, refKubeadmCerts, refNISTPQC, refGovStatement, refPQCDoc},
		MitreTechniques:  []models.MitreTechnique{mitreT1649, mitreT1557},
	}
}

// describeSources summarizes where a certificate was found: a count per kind
// and a short preview.
func describeSources(sources []models.CertificateSource) (summary string, labels []string) {
	counts := map[string]int{}
	order := []string{}
	for _, source := range sources {
		labels = append(labels, source.Label())
		if _, seen := counts[source.Kind]; !seen {
			order = append(order, source.Kind)
		}
		counts[source.Kind]++
	}
	parts := make([]string, 0, len(order))
	for _, kind := range order {
		if kind == "APIServer" {
			parts = append(parts, "the serving chain of the API server")
			continue
		}
		parts = append(parts, fmt.Sprintf("%d %s", counts[kind], plural(counts[kind], kind, kind+"s")))
	}
	return strings.Join(parts, ", "), labels
}

// contentTrustAnchor builds KUBE-PQC-TRUST-001: one CA certificate that
// cluster objects trust.
func contentTrustAnchor(item CertificateItem, v VersionContext) ruleContent {
	label := item.Certificate.Key.Label()
	summary, labels := describeSources(item.Certificate.Sources)
	places := len(item.Certificate.Sources)

	controlPlane := false
	for _, source := range item.Certificate.Sources {
		if source.Kind == "APIServer" || source.Name == "kube-root-ca.crt" || source.Name == "extension-apiserver-authentication" {
			controlPlane = true
			break
		}
	}

	steps := []string{
		fmt.Sprintf("Identify the owner of this CA. It is trusted in %d %s: %s.", places, plural(places, "place", "places"), previewList(labels, 6)),
	}
	if controlPlane {
		steps = append(steps, controlPlaneSignatureSteps(v)...)
	} else {
		steps = append(steps,
			"If cert-manager issues this CA, change the `privateKey` of the CA Certificate. ML-DSA keys are an alpha feature (the design targets cert-manager v1.22, behind the `MLDSAPrivateKeys` feature gate, for SelfSigned and CA issuers). Until you can use it, set `algorithm: ECDSA` with `size: 384`, or `algorithm: RSA` with `size: 3072` or more.",
			"If a Helm chart or an operator generates the CA at install time, look for a key-algorithm value in the chart, or supply your own CA from a PKI that can issue the algorithm you need.",
			"Rotate with overlap: publish the new CA next to the old one in every trust bundle, reissue the leaf certificates, then remove the old CA. A CA that expires many years from now does not rotate by itself.",
		)
	}

	return ruleContent{
		Title: fmt.Sprintf("A trusted CA certificate uses `%s` (trusted in %d %s)", label, places, plural(places, "place", "places")),
		Scope: models.Scope{
			Level:  models.ScopeCluster,
			Detail: fmt.Sprintf("Every client that trusts this CA (%s)", summary),
		},
		Description: fmt.Sprintf("A CA certificate with a `%s` key (fingerprint `%s`, valid until `%s`) is a trust anchor in this cluster. It was found in %s. This key is %s.\n\n", label, shortFingerprint(item.Certificate.Fingerprint), item.Certificate.NotAfter, summary, classNoun(item.Assessment.Class)) +
			item.Assessment.Reason + "\n\n" +
			"A trust anchor matters more than a leaf certificate. A leaf expires in months, but a CA is often valid for ten years, and every certificate under it is only as strong as the CA key. " + signatureTiming,
		Impact: "Whoever can derive the private key of this CA can issue certificates that every client of the CA accepts: a fake API server, a fake webhook, or a client identity.",
		AttackScenario: []string{
			"The attacker reads the CA certificate. It is public: it sits in a ConfigMap, a webhook configuration or an APIService that many identities can read.",
			"With a quantum computer, the attacker derives the CA private key from the public key.",
			"The attacker signs a new certificate with the CA key, for any name the CA is trusted for.",
			"Every client that trusts the CA accepts the forged certificate. For a webhook CA the attacker can answer admission requests; for the cluster client CA the attacker can authenticate as any user or group.",
		},
		Remediation:      "Plan the replacement of this CA with a post-quantum one, and use an interim classical key (RSA 3072 or more, ECDSA P-384) until the issuer supports ML-DSA.",
		RemediationSteps: steps,
		LearnMore:        []models.Reference{refKubernetesMLDSA, refCertManagerMLDSA, refNISTPQC, refGovStatement, refPQCDoc},
		MitreTechniques:  []models.MitreTechnique{mitreT1649},
	}
}

// contentTokenKeys builds KUBE-PQC-TOKEN-001: the ServiceAccount token signing
// keys.
func contentTokenKeys(worst TokenKeyItem, keys []TokenKeyItem, inv Inventory) ruleContent {
	label := worst.Key.Key.Label()
	algorithm := worst.Key.Algorithm
	if algorithm == "" {
		algorithm = "unknown JWS algorithm"
	}

	keyText := make([]string, 0, len(keys))
	for _, key := range keys {
		keyText = append(keyText, fmt.Sprintf("`%s` (%s)", key.Key.Key.Label(), key.Key.Algorithm))
	}

	federation := "No ServiceAccount in the snapshot is annotated for a cloud IAM role."
	if inv.FederatedServiceAccounts > 0 {
		federation = fmt.Sprintf("%d of %d ServiceAccounts are annotated for a cloud IAM role (IRSA, GKE Workload Identity or Azure Workload Identity). The cloud provider accepts a token signed by this key as proof of that role, so the same key also guards those cloud permissions.", inv.FederatedServiceAccounts, inv.ServiceAccounts)
	}

	steps := []string{
		"Know who owns the key. On a self-managed cluster it is the file behind `--service-account-signing-key-file` on kube-apiserver. On a managed service (EKS, GKE, AKS) the provider owns it and you cannot change it: ask for the provider's post-quantum plan.",
		"Kubernetes cannot sign tokens with ML-DSA yet. The work is tracked in kubernetes/kubernetes#141838. " + versionLine(inv.Versions),
		"As an interim step on a self-managed cluster, move to an ECDSA P-384 signing key (tokens are then signed with ES384) or RSA 3072 or more. Add the new public key to `--service-account-key-file` first, switch `--service-account-signing-key-file`, and remove the old public key after the old tokens expire.",
		"Limit what a forged token can do: keep token lifetimes short, bind tokens to an audience, and give each cloud IAM role a trust policy that names one ServiceAccount, not a wildcard.",
	}

	return ruleContent{
		Title: fmt.Sprintf("ServiceAccount tokens are signed with `%s` (%s)", label, algorithm),
		Scope: models.Scope{
			Level:  models.ScopeCluster,
			Detail: fmt.Sprintf("Cluster-wide: every ServiceAccount token (%d ServiceAccounts, %d federated to cloud IAM)", inv.ServiceAccounts, inv.FederatedServiceAccounts),
		},
		Description: fmt.Sprintf("The API server publishes the public keys that verify ServiceAccount tokens at `/openid/v1/jwks`. It lists %d %s: %s. The weakest is %s.\n\n", len(keys), plural(len(keys), "key", "keys"), strings.Join(keyText, ", "), classNoun(worst.Assessment.Class)) +
			worst.Assessment.Reason + "\n\n" +
			"A ServiceAccount token is a signed JSON Web Token, and it is the identity of a pod. The API server, and every system that trusts the cluster issuer, accepts any token with a valid signature. " + federation + "\n\n" +
			signatureTiming,
		Impact: "Whoever can derive the signing key from the published public key can mint a valid token for any ServiceAccount, and through federation for any cloud role bound to one.",
		AttackScenario: []string{
			"The attacker downloads the JWKS document. Any ServiceAccount can read it, and with IRSA or Workload Identity the same keys are on a public OIDC discovery endpoint.",
			"With a quantum computer, the attacker derives the private signing key from the public key.",
			"The attacker writes a token for a privileged ServiceAccount (any namespace, any name, any audience) and signs it.",
			"The API server accepts the token as that ServiceAccount. The cloud provider exchanges a token with the right audience for the IAM role of that ServiceAccount.",
		},
		Remediation:      "Plan the move of the token signing key to a post-quantum algorithm, and use an interim classical key (ECDSA P-384, RSA 3072 or more) where you control the key.",
		RemediationSteps: steps,
		LearnMore:        []models.Reference{refIssuerDiscovery, refKubernetesMLDSA, refNISTPQC, refGovStatement, refPQCDoc},
		MitreTechniques:  []models.MitreTechnique{mitreT1606},
	}
}

// contentPodCertificate builds KUBE-PQC-PODCERT-001: a workload asks for one
// or more pod certificates with a key type that needs action. items holds the
// podCertificate projections of one workload, the most urgent first.
func contentPodCertificate(items []PodCertificateItem) ruleContent {
	first := items[0]
	workload := fmt.Sprintf("%s/%s/%s", first.WorkloadKind, first.Namespace, first.Name)

	var keyTypes, weakVolumes, unknownTypes []string
	interim := false
	seenType := map[string]bool{}
	details := make([]string, 0, len(items))
	for _, item := range items {
		keyType := item.KeyType
		if keyType == "" {
			keyType = "(not set)"
		}
		if !seenType[keyType] {
			seenType[keyType] = true
			keyTypes = append(keyTypes, keyType)
		}
		switch item.Assessment.Class {
		case ClassVulnerable:
			weakVolumes = append(weakVolumes, item.Volume)
		case ClassInterim:
			interim = true
		case ClassUnknown:
			unknownTypes = append(unknownTypes, keyType)
		}
		details = append(details, fmt.Sprintf("Volume `%s` asks the signer `%s` for a `%s` key. This key type is %s. %s", item.Volume, item.SignerName, keyType, classNoun(item.Assessment.Class), item.Assessment.Reason))
	}

	title := fmt.Sprintf("`%s` requests a pod certificate with key type `%s`", workload, keyTypes[0])
	intro := fmt.Sprintf("`%s` has a `podCertificate` projection.", workload)
	if len(items) > 1 {
		title = fmt.Sprintf("`%s` requests %d pod certificates with key %s %s", workload, len(items), plural(len(keyTypes), "type", "types"), joinCode(keyTypes))
		intro = fmt.Sprintf("`%s` has %d `podCertificate` projections.", workload, len(items))
	}

	steps := []string{
		"The Kubernetes v1.37 API has no post-quantum `keyType`: the valid values are `RSA3072`, `RSA4096`, `ECDSAP256`, `ECDSAP384`, `ECDSAP521` and `ED25519`. ML-DSA key types for pod certificates are part of the upstream work in kubernetes/kubernetes#141838.",
	}
	if len(weakVolumes) > 0 {
		steps = append(steps, fmt.Sprintf("Until a post-quantum value exists, change `keyType` in %s %s to `ECDSAP384` (or `RSA3072`). Check first that the signer and every service that verifies the certificate accept that key type.", plural(len(weakVolumes), "volume", "volumes"), joinCode(weakVolumes)))
	}
	if interim {
		steps = append(steps, "`ECDSAP384`, `ECDSAP521`, `RSA3072` and `RSA4096` are the strongest classical choices available today. Keep them, and move to an ML-DSA key type when your cluster version offers one.")
	}
	if len(unknownTypes) > 0 {
		steps = append(steps, fmt.Sprintf("kubesplaining does not recognize key %s %s. Read the API reference of your cluster version. If the value is a post-quantum type that this version of kubesplaining does not know, update kubesplaining or add an exclusion for this finding.", plural(len(unknownTypes), "type", "types"), joinCode(unknownTypes)))
	}
	steps = append(steps, "Add an admission policy that limits `keyType` to the values you allow, so a new workload cannot bring a weaker key type back. Run the scan with `--remediation-patches` for a ready policy.")

	return ruleContent{
		Title: title,
		Scope: models.Scope{
			Level:  models.ScopeWorkload,
			Detail: fmt.Sprintf("Workload `%s`: the identity certificate of its pods", workload),
		},
		Description: intro + " The kubelet makes a key pair of the requested type for each pod, and the signer issues a certificate for it. The pod uses that certificate as its identity (for example for mutual TLS).\n\n" +
			strings.Join(details, "\n\n") + "\n\n" +
			"Pod certificates are short-lived, which limits how long one stolen key is useful. It does not help against a forged one: a party that can break the key type can make a fresh certificate request look valid at any time. " + signatureTiming,
		Impact: "Whoever can break this key type can take the identity of the pods of this workload toward every service that trusts their certificates.",
		AttackScenario: []string{
			"The attacker observes the certificate of a pod. It is sent in every mutual-TLS handshake the pod makes.",
			"With a quantum computer, the attacker derives the private key from the public key in the certificate.",
			"The attacker connects to a peer service and presents the pod certificate with the derived key.",
			"The peer accepts the connection as the workload and applies the authorization of the workload to the attacker.",
		},
		Remediation:      "Use the strongest key type the API offers today (`ECDSAP384` or `RSA3072`), and move to an ML-DSA key type when the cluster supports one.",
		RemediationSteps: steps,
		LearnMore:        []models.Reference{refPodCertificate, refKubernetesMLDSA, refNISTPQC, refPQCDoc},
		MitreTechniques:  []models.MitreTechnique{mitreT1649},
	}
}

// contentCertManager builds KUBE-PQC-CERTMGR-001: the cert-manager
// Certificates of one issuer that ask for a key type that needs action.
// groups holds one entry for each key type, the most urgent first.
func contentCertManager(groups []CertManagerGroup) ruleContent {
	first := groups[0]
	issuer := first.IssuerKind + "/" + first.IssuerName
	if first.IssuerNamespace != "" {
		issuer = first.IssuerKind + "/" + first.IssuerNamespace + "/" + first.IssuerName
	}

	total, defaulted, authorities := 0, 0, 0
	labels := make([]string, 0, len(groups))
	details := make([]string, 0, len(groups))
	for _, group := range groups {
		count := len(group.Certificates)
		total += count
		names := make([]string, 0, count)
		for _, cert := range group.Certificates {
			names = append(names, cert.Namespace+"/"+cert.Name)
			if cert.Defaulted {
				defaulted++
			}
			if cert.IsCA {
				authorities++
			}
		}
		labels = append(labels, group.Key.Label())
		details = append(details, fmt.Sprintf("`%s`: %d %s (%s). This key type is %s. %s", group.Key.Label(), count, plural(count, "Certificate", "Certificates"), previewList(names, 8), classNoun(group.Assessment.Class), group.Assessment.Reason))
	}

	notes := ""
	if defaulted > 0 {
		notes += fmt.Sprintf(" %d of them %s not set `spec.privateKey.algorithm`, so the key type is the cert-manager default (RSA 2048).", defaulted, plural(defaulted, "does", "do"))
	}
	if authorities > 0 {
		notes += fmt.Sprintf(" %d of them %s `isCA: true`: a CA certificate, and every certificate it signs depends on this key.", authorities, plural(authorities, "sets", "set"))
	}

	return ruleContent{
		Title: fmt.Sprintf("%d cert-manager %s `%s` for %s keys", total, plural(total, "Certificate asks", "Certificates ask"), issuer, joinCode(labels)),
		Scope: models.Scope{
			Level:  models.ScopeCluster,
			Detail: fmt.Sprintf("%d %s issued by `%s`", total, plural(total, "certificate", "certificates"), issuer),
		},
		Description: fmt.Sprintf("%d cert-manager %s with issuer `%s` %s a private key type that needs a post-quantum plan.%s\n\n", total, plural(total, "Certificate", "Certificates"), issuer, plural(total, "requests", "request"), notes) +
			strings.Join(details, "\n\n") + "\n\n" +
			"A cert-manager Certificate is a request: it names the key algorithm, and cert-manager generates the key and renews the certificate on a schedule. That makes this the easiest place to change an algorithm, because one field in the Certificate moves the key at the next renewal. " + signatureTiming,
		Impact: "Whoever can break these key types can impersonate every service that serves one of these certificates.",
		AttackScenario: []string{
			"The attacker collects the public certificates of the services. Each one is sent in every TLS handshake.",
			"With a quantum computer, the attacker derives a private key from the public key in a certificate.",
			"The attacker serves the real certificate with the derived key from a position on the network path.",
			"Clients accept the attacker as the service and send it their requests and credentials.",
		},
		Remediation: "Set `spec.privateKey` on these Certificates to the strongest algorithm the issuer supports: ML-DSA where available, otherwise ECDSA 384 or RSA 3072 or more.",
		RemediationSteps: []string{
			"Check what your cert-manager version and issuer support. The cert-manager design for ML-DSA keys targets alpha in v1.22 behind the `MLDSAPrivateKeys` feature gate, with `privateKey: {algorithm: MLDSA, size: 65}`, for the SelfSigned and CA issuers. ACME, Vault and external issuers decide for themselves whether they sign an ML-DSA request.",
			"Where ML-DSA is not available yet, set `spec.privateKey.algorithm: ECDSA` with `size: 384`, or `algorithm: RSA` with `size: 3072` or more. Set `rotationPolicy: Always` so the key is replaced at the next renewal, then trigger one with `cmctl renew`.",
			"Check that every client of the service accepts the new algorithm before you change a certificate that external clients use.",
			"Add an admission policy that limits `spec.privateKey` to the algorithms you allow, and scan chart output with `kubesplaining scan-resource` in CI, so a new Certificate cannot bring a weak key back. Run the scan with `--remediation-patches` for a ready policy.",
		},
		LearnMore:       []models.Reference{refCertManagerMLDSA, refNISTPQC, refGovStatement, refPQCDoc},
		MitreTechniques: []models.MitreTechnique{mitreT1649, mitreT1557},
	}
}

// contentRequests builds KUBE-PQC-CSR-001: recent CertificateSigningRequests
// to one signer with a classical key type.
func contentRequests(group RequestGroup) ruleContent {
	label := group.Key.Label()
	count := len(group.Requests)

	steps := []string{}
	if group.KubeletSigner {
		steps = append(steps,
			"These requests come from the kubelet, which chooses the key type itself. No kubelet setting changes it in Kubernetes v1.37 or earlier. Upstream work to make it configurable is part of kubernetes/kubernetes#141838.",
			"Keep kubelet certificate rotation on, so each node gets a new key at the next rotation after an upgrade changes the key type.",
		)
	} else {
		steps = append(steps,
			fmt.Sprintf("Find what creates these requests (%s) and change the key type it generates: ML-DSA where the signer and the API server accept it, otherwise ECDSA P-384 or RSA 3072 or more.", previewList(group.Requests, 5)),
			"A kube-apiserver built with Go 1.26 or earlier (Kubernetes v1.37 and earlier) rejects an ML-DSA signing request, because it cannot verify the signature of the request.",
		)
	}
	steps = append(steps, "CertificateSigningRequest objects are deleted about an hour after they are issued, so this list shows recent activity only. Read the API audit log for a longer history.")

	return ruleContent{
		Title: fmt.Sprintf("%d recent certificate %s to signer `%s` %s `%s` keys", count, plural(count, "request", "requests"), group.SignerName, plural(count, "uses", "use"), label),
		Scope: models.Scope{
			Level:  models.ScopeCluster,
			Detail: fmt.Sprintf("Certificates issued by signer `%s`", group.SignerName),
		},
		Description: fmt.Sprintf("%d CertificateSigningRequest %s for signer `%s` carry a `%s` public key: %s. This key type is %s.\n\n", count, plural(count, "object", "objects"), group.SignerName, label, previewList(group.Requests, 8), classNoun(group.Assessment.Class)) +
			group.Assessment.Reason + "\n\n" +
			"A CertificateSigningRequest asks a cluster signer for a certificate. The key type of the request becomes the key type of the certificate, so these objects show which algorithms the cluster is issuing right now. kubesplaining reads only the key algorithm of each request, not its subject. " + signatureTiming,
		Impact:           "The signer keeps issuing certificates with a key type that a quantum computer breaks.",
		AttackScenario:   nil,
		Remediation:      "Change the key type that the requester generates, where the requester lets you.",
		RemediationSteps: steps,
		LearnMore:        []models.Reference{refCSR, refKubernetesMLDSA, refNISTPQC, refPQCDoc},
		MitreTechniques:  []models.MitreTechnique{mitreT1649},
	}
}

// contentTLSSecrets builds KUBE-PQC-TLSSECRET-001: the TLS Secrets of one
// namespace whose certificate has a key type that needs action. groups holds
// one entry for each key type, the most urgent first.
func contentTLSSecrets(groups []TLSSecretGroup) ruleContent {
	namespace := groups[0].Namespace
	total := 0
	labels := make([]string, 0, len(groups))
	details := make([]string, 0, len(groups))
	for _, group := range groups {
		count := len(group.Secrets)
		total += count
		labels = append(labels, group.Key.Label())
		details = append(details, fmt.Sprintf("`%s`: %d %s (%s). This key type is %s. %s", group.Key.Label(), count, plural(count, "Secret", "Secrets"), previewList(group.Secrets, 8), classNoun(group.Assessment.Class), group.Assessment.Reason))
	}

	return ruleContent{
		Title: fmt.Sprintf("%d TLS %s in namespace `%s` %s %s certificates", total, plural(total, "Secret", "Secrets"), namespace, plural(total, "holds", "hold"), joinCode(labels)),
		Scope: models.Scope{
			Level:  models.ScopeNamespace,
			Detail: fmt.Sprintf("Namespace `%s`: %d TLS %s", namespace, total, plural(total, "Secret", "Secrets")),
		},
		Description: fmt.Sprintf("%d `kubernetes.io/tls` %s in namespace `%s` %s a certificate with a key type that needs a post-quantum plan.\n\n", total, plural(total, "Secret", "Secrets"), namespace, plural(total, "holds", "hold")) +
			strings.Join(details, "\n\n") + "\n\n" +
			"These certificates were read because the scan ran with `--pqc-inspect-tls-secrets`. Only the public certificate in `tls.crt` was parsed, and only its algorithm, size, dates and fingerprint were kept. The private key in `tls.key` was not read. " + signatureTiming,
		Impact: "Whoever can break these key types can impersonate the services that serve these certificates.",
		AttackScenario: []string{
			"The attacker collects the public certificate of a service. It is sent in every TLS handshake.",
			"With a quantum computer, the attacker derives the private key from the public key in the certificate.",
			"The attacker serves the real certificate with the derived key from a position on the network path.",
			"Clients accept the attacker as the service and send it their requests and credentials.",
		},
		Remediation: "Reissue these certificates with the strongest algorithm their issuer supports: ML-DSA where available, otherwise ECDSA P-384 or RSA 3072 or more.",
		RemediationSteps: []string{
			"Find the issuer of each Secret. A Secret with a `cert-manager.io/certificate-name` annotation belongs to a cert-manager Certificate: change `spec.privateKey` there (see KUBE-PQC-CERTMGR-001). A Secret without it was created by hand or by another tool.",
			"For a certificate from a public CA, ask the CA which algorithms it issues. Public CAs follow the browser root programs, which set their own post-quantum schedule.",
			"Reissue with ECDSA P-384 or RSA 3072 or more where ML-DSA is not available, and check that every client accepts the new algorithm before you switch.",
		},
		LearnMore:       []models.Reference{refCertManagerMLDSA, refNISTPQC, refGovStatement, refPQCDoc},
		MitreTechniques: []models.MitreTechnique{mitreT1649, mitreT1557},
	}
}

// shortFingerprint is the first 16 hex characters of a fingerprint, enough to
// tell certificates apart in text and in a finding ID.
func shortFingerprint(fingerprint string) string {
	if len(fingerprint) > 16 {
		return fingerprint[:16]
	}
	return fingerprint
}
