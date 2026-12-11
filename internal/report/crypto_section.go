// Package report - data for the Cryptography tab.
//
// The findings of the pqc module list only what needs action. This tab lists
// the whole cryptography inventory of the snapshot, the accepted algorithms
// too, so a reader can see what is done as well as what is left. It is built
// from the snapshot with pqc.BuildInventory, the same function the module
// uses, and with the same profile, so the tab and the findings agree.
//
// The tab is hidden when the snapshot shows no cryptography: a manifest scan
// without certificates, a snapshot from an older collector, and a report
// regenerated from findings.json (which carries no snapshot).
package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/analyzer/pqc"
	"github.com/0hardik1/kubesplaining/internal/models"
)

// CryptoSection feeds the Cryptography tab.
type CryptoSection struct {
	// Show is false when the snapshot shows no cryptography.
	Show bool
	// ProfileLabel is the display name of the policy profile ("NIST").
	ProfileLabel string
	// ProfileFlag is the --pqc-profile value ("nist").
	ProfileFlag string
	// Counts is the row count of each class, for the strip under the heading.
	Counts []CryptoClassCount
	// NeedsAction is the count of rows that are not an accepted post-quantum
	// algorithm. The tab button shows it.
	NeedsAction int
	// Total is the count of all rows.
	Total  int
	Groups []CryptoGroup
}

// CryptoClassCount is one entry of the class strip.
type CryptoClassCount struct {
	Class string // CSS key: "post-quantum", "interim-classical", ...
	Label string
	Count int
}

// CryptoGroup is one table of the tab.
type CryptoGroup struct {
	Title string
	// Lede says what the table lists and why it matters.
	Lede string
	// RuleID is the rule that reports the rows of this table that need action.
	RuleID string
	Rows   []CryptoRow
	// Note is shown in place of the table when there are no rows.
	Note string
}

// CryptoRow is one inventory entry.
type CryptoRow struct {
	// Where names the place the algorithm is used.
	Where string
	// Detail is a secondary line: sources, counts, the signer.
	Detail string
	// Algorithm is the key type or the key-exchange group.
	Algorithm string
	// Class is the CSS key of the class, and ClassLabel its display name.
	Class      string
	ClassLabel string
	// Reason is the policy-table reason for the class.
	Reason string
	// Expires is the notAfter date of a certificate (YYYY-MM-DD), when known.
	Expires string
	// Repeated is true for a row that another table lists too: the CA
	// certificates of the serving chain are also trusted CA certificates. The
	// counts skip such a row, so one certificate is counted once.
	Repeated bool
}

// buildCryptoSection builds the tab data from the snapshot. profile is the
// --pqc-profile value; an empty or unknown value selects the default.
func buildCryptoSection(snapshot models.Snapshot, profile string) CryptoSection {
	parsed, ok := pqc.ParseProfile(profile)
	if !ok {
		parsed = pqc.ProfileNIST
	}
	inv := pqc.BuildInventory(snapshot, parsed)
	if inv.Empty() {
		return CryptoSection{}
	}

	section := CryptoSection{
		Show:         true,
		ProfileLabel: parsed.Label(),
		ProfileFlag:  string(parsed),
	}

	// Key exchange.
	exchange := CryptoGroup{
		Title:  "Key exchange",
		Lede:   "The group that the API endpoint negotiated with this scanner. A classical key exchange is the urgent case: traffic recorded today can be decrypted later. This row shows the path from the scanner to the API endpoint only, not kubelet, etcd, webhook or service-mesh connections.",
		RuleID: pqc.RuleKeyExchange,
		Note:   "The snapshot has no TLS handshake with the API endpoint (a manifest scan, an older snapshot, or a handshake that failed).",
	}
	if endpoint := inv.Endpoint; endpoint != nil {
		detail := []string{endpoint.TLSVersion}
		if endpoint.CipherSuite != "" {
			detail = append(detail, endpoint.CipherSuite)
		}
		switch {
		case endpoint.MLKEM1024Supported:
			detail = append(detail, "ML-KEM-1024 hybrid: supported")
		case endpoint.MLKEM1024Probed:
			detail = append(detail, "ML-KEM-1024 hybrid: not supported")
		default:
			detail = append(detail, "ML-KEM-1024 hybrid: not tested")
		}
		group := endpoint.Group
		if group == "" {
			group = "not reported"
		}
		exchange.Rows = append(exchange.Rows, cryptoRow("API endpoint (scanner to API server)", strings.Join(detail, " · "), group, endpoint.Assessment, ""))
	}
	section.Groups = append(section.Groups, exchange)

	// The API server certificate chain.
	chain := CryptoGroup{
		Title:  "API server certificate",
		Lede:   "The certificate chain that the API endpoint presented. Every client uses it to check that it talks to the real API server.",
		RuleID: pqc.RuleServingCertificate,
		Note:   "The snapshot has no certificate chain for the API endpoint.",
	}
	for i, entry := range inv.ServingChain {
		row := cryptoRow(titleFirst(entry.Position)+" certificate", "signed with "+entry.Certificate.SignatureAlgorithm, entry.Certificate.Key.Label(), entry.Assessment, entry.Certificate.NotAfter)
		row.Repeated = i > 0
		chain.Rows = append(chain.Rows, row)
	}
	section.Groups = append(section.Groups, chain)

	// Trusted CA certificates.
	anchors := CryptoGroup{
		Title:  "Trusted CA certificates",
		Lede:   "Each unique CA certificate that cluster objects trust: the cluster root CA, webhook and APIService CA bundles, and named trust-bundle ConfigMaps. One row for each certificate, however many objects carry it.",
		RuleID: pqc.RuleTrustAnchor,
		Note:   "The snapshot shows no CA certificates.",
	}
	for _, anchor := range inv.TrustAnchors {
		where, detail := describeCertificateSources(anchor.Certificate.Sources)
		anchors.Rows = append(anchors.Rows, cryptoRow(where, detail, anchor.Certificate.Key.Label(), anchor.Assessment, anchor.Certificate.NotAfter))
	}
	section.Groups = append(section.Groups, anchors)

	// ServiceAccount token signing keys.
	tokens := CryptoGroup{
		Title:  "ServiceAccount token signing keys",
		Lede:   "The public keys that verify ServiceAccount tokens, from the issuer JWKS. They are the trust root of pod identity." + serviceAccountReach(inv.ServiceAccounts, inv.FederatedServiceAccounts),
		RuleID: pqc.RuleTokenKeys,
		Note:   "The snapshot has no issuer JWKS (a manifest scan, an older snapshot, or an API server that does not serve /openid/v1/jwks to this identity).",
	}
	for _, key := range inv.TokenKeys {
		where := "Signing key"
		if key.Key.KeyID != "" {
			where = "Key " + shortID(key.Key.KeyID)
		}
		detail := ""
		if key.Key.Algorithm != "" {
			detail = "tokens signed with " + key.Key.Algorithm
		}
		tokens.Rows = append(tokens.Rows, cryptoRow(where, detail, key.Key.Key.Label(), key.Assessment, ""))
	}
	section.Groups = append(section.Groups, tokens)

	// Pod certificates. The three groups below are listed only when the
	// cluster uses the feature, so an ordinary cluster does not get three
	// empty tables.
	if len(inv.PodCertificates) > 0 {
		group := CryptoGroup{
			Title:  "Pod certificates",
			Lede:   "Workloads that ask for a pod certificate with a podCertificate projected volume. The kubelet makes a key pair of the requested type for each pod.",
			RuleID: pqc.RulePodCertificate,
		}
		for _, item := range inv.PodCertificates {
			keyType := item.KeyType
			if keyType == "" {
				keyType = "not set"
			}
			group.Rows = append(group.Rows, cryptoRow(
				fmt.Sprintf("%s/%s/%s", item.WorkloadKind, item.Namespace, item.Name),
				fmt.Sprintf("volume %s · signer %s · keyType %s", item.Volume, item.SignerName, keyType),
				item.Key.Label(), item.Assessment, ""))
		}
		section.Groups = append(section.Groups, group)
	}

	if len(inv.CertManager) > 0 {
		group := CryptoGroup{
			Title:  "cert-manager Certificates",
			Lede:   "The key type that each cert-manager Certificate requests, grouped by issuer. One field in the Certificate changes the key at the next renewal.",
			RuleID: pqc.RuleCertManager,
		}
		for _, entry := range inv.CertManager {
			issuer := entry.IssuerKind + "/" + entry.IssuerName
			if entry.IssuerNamespace != "" {
				issuer = entry.IssuerKind + "/" + entry.IssuerNamespace + "/" + entry.IssuerName
			}
			names := make([]string, 0, len(entry.Certificates))
			for _, cert := range entry.Certificates {
				names = append(names, cert.Namespace+"/"+cert.Name)
			}
			group.Rows = append(group.Rows, cryptoRow(issuer, countedPreview(len(names), "Certificate", "Certificates", names), entry.Key.Label(), entry.Assessment, ""))
		}
		section.Groups = append(section.Groups, group)
	}

	if len(inv.Requests) > 0 {
		group := CryptoGroup{
			Title:  "Certificate signing requests",
			Lede:   "The key type of recent CertificateSigningRequests, grouped by signer. Kubernetes deletes these objects about an hour after it issues the certificate, so this is recent activity only.",
			RuleID: pqc.RuleRequests,
		}
		for _, entry := range inv.Requests {
			group.Rows = append(group.Rows, cryptoRow(entry.SignerName, countedPreview(len(entry.Requests), "request", "requests", entry.Requests), entry.Key.Label(), entry.Assessment, ""))
		}
		section.Groups = append(section.Groups, group)
	}

	// TLS Secrets. This group is always listed, because its empty state tells
	// the reader how to turn the collection on.
	secrets := CryptoGroup{
		Title:  "TLS Secrets",
		Lede:   "The key type of the certificate in each kubernetes.io/tls Secret, grouped by namespace. Only the public certificate is read, never the private key.",
		RuleID: pqc.RuleTLSSecrets,
		Note:   "Not collected. The collector reads no Secret value unless you opt in. Collect the snapshot with --pqc-inspect-tls-secrets to list the certificates in TLS Secrets.",
	}
	if inv.TLSSecretsInspected {
		secrets.Note = "The snapshot has no TLS Secrets with a certificate that could be read."
	}
	for _, entry := range inv.TLSSecrets {
		secrets.Rows = append(secrets.Rows, cryptoRow("Namespace "+entry.Namespace, countedPreview(len(entry.Secrets), "Secret", "Secrets", entry.Secrets), entry.Key.Label(), entry.Assessment, ""))
	}
	section.Groups = append(section.Groups, secrets)

	// The most urgent rows first. The certificate chain keeps its own order
	// (leaf, intermediate, root).
	for i := range section.Groups {
		if section.Groups[i].RuleID == pqc.RuleServingCertificate {
			continue
		}
		rows := section.Groups[i].Rows
		sort.SliceStable(rows, func(a, b int) bool {
			return pqc.Class(rows[a].Class).Rank() > pqc.Class(rows[b].Class).Rank()
		})
	}

	// The class strip, in a fixed order, with zero counts left out.
	counts := map[string]int{}
	for _, group := range section.Groups {
		for _, row := range group.Rows {
			if row.Repeated {
				continue
			}
			counts[row.Class]++
			section.Total++
			if row.Class != string(pqc.ClassPostQuantum) {
				section.NeedsAction++
			}
		}
	}
	for _, class := range []pqc.Class{pqc.ClassVulnerable, pqc.ClassInterim, pqc.ClassBelowProfile, pqc.ClassUnknown, pqc.ClassPostQuantum} {
		if count := counts[string(class)]; count > 0 {
			section.Counts = append(section.Counts, CryptoClassCount{Class: string(class), Label: class.Label(), Count: count})
		}
	}
	return section
}

// linkRules keeps the rule link of a table only when the report lists a
// finding of that rule, so the link always has a target. anchors is the
// finding-ID to anchor map of the report: its values are "finding-<RuleID>".
func (s *CryptoSection) linkRules(anchors map[string]string) {
	listed := map[string]bool{}
	for _, anchor := range anchors {
		listed[strings.TrimPrefix(anchor, "finding-")] = true
	}
	for i := range s.Groups {
		if !listed[s.Groups[i].RuleID] {
			s.Groups[i].RuleID = ""
		}
	}
}

// serviceAccountReach says how many identities depend on the token signing
// keys. It is empty when the snapshot lists no ServiceAccounts.
func serviceAccountReach(total, federated int) string {
	if total == 0 {
		return ""
	}
	noun := "ServiceAccounts depend"
	if total == 1 {
		noun = "ServiceAccount depends"
	}
	text := fmt.Sprintf(" %d %s on them in this snapshot", total, noun)
	if federated > 0 {
		text += fmt.Sprintf(", and %d of those also sign in to a cloud IAM role with these tokens", federated)
	}
	return text + "."
}

// cryptoRow builds one row from an assessment.
func cryptoRow(where, detail, algorithm string, assessment pqc.Assessment, notAfter string) CryptoRow {
	return CryptoRow{
		Where:      where,
		Detail:     detail,
		Algorithm:  algorithm,
		Class:      string(assessment.Class),
		ClassLabel: assessment.Class.Label(),
		Reason:     assessment.Reason,
		Expires:    dateOnly(notAfter),
	}
}

// describeCertificateSources names where a CA certificate is trusted. The
// first line is the most recognizable source; the second line counts the rest.
func describeCertificateSources(sources []models.CertificateSource) (where, detail string) {
	if len(sources) == 0 {
		return "Unknown source", ""
	}
	// Group by kind and name, so "kube-root-ca.crt in 40 namespaces" is one
	// entry, not forty.
	type entry struct {
		kind, name string
		namespaces int
		first      models.CertificateSource
	}
	var order []string
	byKey := map[string]*entry{}
	for _, source := range sources {
		key := source.Kind + "/" + source.Name
		item, ok := byKey[key]
		if !ok {
			item = &entry{kind: source.Kind, name: source.Name, first: source}
			byKey[key] = item
			order = append(order, key)
		}
		item.namespaces++
	}
	parts := make([]string, 0, len(order))
	for _, key := range order {
		item := byKey[key]
		switch {
		case item.kind == "APIServer":
			parts = append(parts, "API server "+item.first.Field)
		case item.namespaces > 1:
			parts = append(parts, fmt.Sprintf("%s %s in %d namespaces", item.kind, item.name, item.namespaces))
		case item.first.Namespace != "":
			parts = append(parts, fmt.Sprintf("%s %s/%s", item.kind, item.first.Namespace, item.name))
		default:
			parts = append(parts, fmt.Sprintf("%s %s", item.kind, item.name))
		}
	}
	where = parts[0]
	if len(parts) > 1 {
		rest := parts[1:]
		if len(rest) > 4 {
			detail = fmt.Sprintf("also: %s and %d more", strings.Join(rest[:4], ", "), len(rest)-4)
		} else {
			detail = "also: " + strings.Join(rest, ", ")
		}
	}
	return where, detail
}

// countedPreview renders "3 Secrets: a, b, c" with at most four names.
func countedPreview(count int, singular, plural string, names []string) string {
	noun := plural
	if count == 1 {
		noun = singular
	}
	shown := names
	suffix := ""
	if len(shown) > 4 {
		suffix = fmt.Sprintf(" and %d more", len(shown)-4)
		shown = shown[:4]
	}
	return fmt.Sprintf("%d %s: %s%s", count, noun, strings.Join(shown, ", "), suffix)
}

// dateOnly cuts an RFC 3339 time to its date.
func dateOnly(value string) string {
	if len(value) >= 10 {
		return value[:10]
	}
	return value
}

// shortID cuts a long key ID so it fits a table cell.
func shortID(id string) string {
	if len(id) > 16 {
		return id[:16] + "…"
	}
	return id
}

// titleFirst upper-cases the first letter of an ASCII word.
func titleFirst(word string) string {
	if word == "" {
		return word
	}
	return strings.ToUpper(word[:1]) + word[1:]
}
