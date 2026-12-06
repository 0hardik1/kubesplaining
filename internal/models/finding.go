// Package models defines the shared data types produced by the collector and consumed by the analyzers, exclusions,
// scoring, and report packages. Snapshot holds cluster state; Finding is the unit analyzers emit; EscalationHop and
// related types describe privilege-escalation chains.
package models

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Finding is the common output of every analyzer module: a scored, categorized observation tied to a subject or resource.
//
// The richer fields below (Scope, Impact, AttackScenario, RemediationSteps, LearnMore, MitreTechniques) are
// optional but strongly preferred over a single-paragraph Description+Remediation. They power the structured
// HTML report sections so a senior reviewer can grasp blast radius at a glance and a junior engineer can
// follow the attack scenario and remediation steps.
type Finding struct {
	ID               string           `json:"id"`       // deterministic unique key ("RULE:ns:name")
	RuleID           string           `json:"rule_id"`  // rule identifier, stable across runs
	Severity         Severity         `json:"severity"` // bucketed severity used for filtering and display
	Score            float64          `json:"score"`    // numeric 0–10 score, already clamped
	Category         RiskCategory     `json:"category"` // risk category for grouping in the report
	Title            string           `json:"title"`
	Description      string           `json:"description"`
	Subject          *SubjectRef      `json:"subject,omitempty"`  // RBAC subject this finding is about, when applicable
	Resource         *ResourceRef     `json:"resource,omitempty"` // cluster resource this finding is about, when applicable
	Namespace        string           `json:"namespace,omitempty"`
	Scope            Scope            `json:"scope,omitzero"`              // explicit blast radius (cluster | namespace | workload | object)
	Impact           string           `json:"impact,omitempty"`            // one-line concrete blast-radius statement
	AttackScenario   []string         `json:"attack_scenario,omitempty"`   // ordered narrative steps an attacker would take
	Evidence         json.RawMessage  `json:"evidence,omitempty"`          // analyzer-specific JSON payload describing what was found
	Remediation      string           `json:"remediation"`                 // one-line summary fix
	RemediationSteps []string         `json:"remediation_steps,omitempty"` // ordered concrete actions, kubectl/YAML examples allowed
	References       []string         `json:"references,omitempty"`
	LearnMore        []Reference      `json:"learn_more,omitempty"`       // structured references (Title + URL)
	MitreTechniques  []MitreTechnique `json:"mitre_techniques,omitempty"` // ATT&CK technique IDs for Containers / Kubernetes
	EscalationPath   []EscalationHop  `json:"escalation_path,omitempty"`  // populated by the privesc module
	// AlternateEscalationPath is a route to the same sink that survives the binding cut
	// this finding's RemediationHint recommends. Non-empty means the printed fix is not
	// sufficient on its own, and the finding also carries the tag
	// "privesc:survives-first-cut". Empty (the common case) means one of three things:
	// no such route exists within the searched depth; the chain is synthetic-rooted so
	// no binding cut was modeled; or a surviving route exists but is longer than the
	// configured search depth (--max-privesc-depth, default 5), since the alternate
	// search runs on the same depth bound as the primary search that found this path.
	AlternateEscalationPath []EscalationHop `json:"alternate_escalation_path,omitempty"`
	Frameworks              []FrameworkRef  `json:"frameworks,omitempty"` // compliance/hardening controls this rule maps to (CIS, NSA, …); populated post-analysis from the static mapping table
	Excluded                bool            `json:"excluded"`             // set post-analysis by the exclusions matcher
	ExclusionReason         string          `json:"exclusion_reason,omitempty"`
	Tags                    []string        `json:"tags,omitempty"` // free-form labels like "module:rbac", "check:wildcardVerbs"
	// RemediationHint is the structured fix payload: a kubectl patch and / or equivalent
	// Kyverno / Gatekeeper policies and / or a minimal RBAC diff. Optional and additive —
	// nil means the analyzer hasn't supplied a structured fix yet, in which case JSON
	// consumers and the HTML report fall back to the prose Remediation + RemediationSteps
	// fields. Populated by the per-analyzer remediation generators landed in Wave 1.
	RemediationHint *RemediationHint `json:"remediation_hint,omitempty"`
	// ScoreFactors carries the composite-formula inputs that produced Finding.Score, when
	// the analyzer chose to populate them. Nil keeps the existing hand-picked-score path
	// intact; the scoring-tooltip in the HTML report degrades gracefully when nil.
	ScoreFactors *ScoreFactors `json:"score_factors,omitempty"`
}

// RemediationHint is the structured fix payload attached to a Finding. Every field is
// optional so analyzers can fill in whichever surface they support: a kubectl patch (the
// imperative fix), a Kyverno / Gatekeeper policy (the admission-time prevention),
// and an RBAC diff (the minimal binding / role edit that breaks a privesc chain). HTML
// renders these conditionally; JSON serializes them as a single nested object; SARIF
// surfaces the whole struct as one extra property so downstream tools can parse it.
type RemediationHint struct {
	// Patch is a kubectl strategic-merge / merge / JSON patch against a specific target.
	Patch *KubectlPatch `json:"patch,omitempty"`
	// KyvernoPolicy is raw YAML for an equivalent Kyverno ValidatingPolicy
	// (policies.kyverno.io/v1, Kyverno 1.17 or later) that would have blocked the
	// offending configuration at admission time.
	KyvernoPolicy string `json:"kyverno_policy,omitempty"`
	// GatekeeperPolicy is raw YAML for an OPA Gatekeeper ConstraintTemplate + Constraint
	// pair equivalent to KyvernoPolicy. Both fields can be populated for the same finding.
	GatekeeperPolicy string `json:"gatekeeper_policy,omitempty"`
	// RBACDiff is a unified diff of the smallest (Cluster)RoleBinding / (Cluster)Role edit
	// that breaks the privilege chain. Used by privesc + rbac findings, where a kubectl
	// patch is awkward and a "delete subject from binding" change is the right answer.
	RBACDiff string `json:"rbac_diff,omitempty"`
}

// KubectlPatch is the structured form of a `kubectl patch <kind> <name> -p <body>`
// command. Body is the raw JSON patch payload; Command is the pre-rendered shell command
// for HTML display. Holding both lets the JSON output stay machine-readable while the
// HTML report shows a copy-pasteable string without re-rendering on the client side.
type KubectlPatch struct {
	// Type is the patch strategy: "strategic" (kubectl default), "merge" (RFC 7396), or
	// "json" (RFC 6902). Mirrors kubectl's --type flag.
	Type string `json:"type"`
	// Target identifies the cluster object the patch applies to.
	Target PatchTarget `json:"target"`
	// Body is the raw patch payload as JSON. For strategic-merge / merge patches this is
	// the partial object spec; for JSON patches it is the operation array.
	Body json.RawMessage `json:"body"`
	// Command is the pre-rendered shell command (e.g. `kubectl patch deployment foo -n bar
	// --type=strategic --patch '{...}'`) so the HTML report can render it inside a copy
	// button without reconstructing it client-side.
	Command string `json:"command,omitempty"`
}

// PatchTarget identifies one Kubernetes object by Kind + APIVersion + Name and, when
// namespaced, Namespace. Used by KubectlPatch to scope the patch to a single resource.
type PatchTarget struct {
	Kind       string `json:"kind"`
	APIVersion string `json:"api_version,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
}

// ScoreFactors is the JSON-serializable companion to scoring.Factors. It carries the
// four inputs of the composite formula (base × exploitability × blast + chain) so the
// HTML report's scoring tooltip can show why a finding got the score it got. Decoupled
// from scoring.Factors to avoid a models→scoring import cycle: the scoring package
// converts a Factors into a *ScoreFactors when the analyzer asks for both back via
// scoring.ComposeWithFactors.
type ScoreFactors struct {
	Base           float64 `json:"base"`
	Exploitability float64 `json:"exploitability"`
	BlastRadius    float64 `json:"blast_radius"`
	ChainModifier  float64 `json:"chain_modifier"`
}

// FrameworkRef cites one control in an external compliance or hardening framework that a finding maps to.
// Decoupled from MitreTechnique because MITRE is an attacker-technique taxonomy whereas Frameworks are
// auditor-facing compliance claims (CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening Guide, …).
type FrameworkRef struct {
	Framework string `json:"framework"`       // canonical framework slug, e.g. "CIS-1.9" or "NSA-CISA-1.2"
	Control   string `json:"control"`         // control identifier within the framework, e.g. "5.1.3"
	Title     string `json:"title,omitempty"` // human-readable title of the control
	URL       string `json:"url,omitempty"`   // optional deep link to the control description
}

// Reference is a structured external citation (e.g. CIS benchmark, MITRE ATT&CK technique, K8s docs).
// Title is what a reader sees; URL is the link target.
type Reference struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// MitreTechnique names a single MITRE ATT&CK technique relevant to the finding (Containers / Kubernetes matrices).
type MitreTechnique struct {
	ID   string `json:"id"`   // e.g. "T1611"
	Name string `json:"name"` // e.g. "Escape to Host"
	URL  string `json:"url"`  // e.g. "https://attack.mitre.org/techniques/T1611/"
}

// Scope captures the explicit blast radius of a finding. It is what the reader sees
// when asking "how much of the cluster is exposed by this single finding?". Level is
// the bucket used for sorting/filtering; Detail is the human-readable description
// that names specific namespaces, workload, or object.
type Scope struct {
	Level  ScopeLevel `json:"level"`            // cluster | namespace | workload | object
	Detail string     `json:"detail,omitempty"` // human-readable, e.g. "Cluster-wide (all namespaces)" or "Namespace: prod (12 secrets, 4 service accounts)"
}

// ScopeLevel is the bucketed scope level for filtering and sorting.
type ScopeLevel string

const (
	ScopeCluster   ScopeLevel = "cluster"   // affects every namespace / cluster-scoped object
	ScopeNamespace ScopeLevel = "namespace" // affects one namespace
	ScopeWorkload  ScopeLevel = "workload"  // affects one workload (Deployment/DaemonSet/StatefulSet/Job/CronJob/Pod)
	ScopeObject    ScopeLevel = "object"    // affects a single object (Secret, ConfigMap, NetworkPolicy, etc.)
)

// Rank returns an integer ordering: cluster > namespace > workload > object. Used to sort/filter by blast radius.
func (s ScopeLevel) Rank() int {
	switch s {
	case ScopeCluster:
		return 4
	case ScopeNamespace:
		return 3
	case ScopeWorkload:
		return 2
	case ScopeObject:
		return 1
	default:
		return 0
	}
}

// Label returns the human-readable label for a scope level.
func (s ScopeLevel) Label() string {
	switch s {
	case ScopeCluster:
		return "Cluster"
	case ScopeNamespace:
		return "Namespace"
	case ScopeWorkload:
		return "Workload"
	case ScopeObject:
		return "Object"
	default:
		return "Unknown"
	}
}

// Severity is the bucketed severity level attached to every Finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// ParseSeverity parses a case-insensitive severity string; an empty input is accepted as SeverityInfo.
func ParseSeverity(value string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CRITICAL":
		return SeverityCritical, nil
	case "HIGH":
		return SeverityHigh, nil
	case "MEDIUM":
		return SeverityMedium, nil
	case "LOW":
		return SeverityLow, nil
	case "INFO", "":
		return SeverityInfo, nil
	default:
		return "", fmt.Errorf("unsupported severity %q", value)
	}
}

// Rank returns an integer ordering suitable for sorting (higher = more severe); INFO is 1, CRITICAL is 5.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	default:
		return 1
	}
}

// Down returns the next-lower severity bucket. INFO is the floor and stays INFO. Used by
// the engine's admission-aware reweight stage to drop a finding by exactly one bucket.
func (s Severity) Down() Severity {
	switch s {
	case SeverityCritical:
		return SeverityHigh
	case SeverityHigh:
		return SeverityMedium
	case SeverityMedium:
		return SeverityLow
	case SeverityLow:
		return SeverityInfo
	default:
		return SeverityInfo
	}
}

// RiskCategory classifies what kind of security impact a Finding represents for use in summaries and dashboards.
type RiskCategory string

const (
	CategoryPrivilegeEscalation        RiskCategory = "privilege_escalation"
	CategoryDataExfiltration           RiskCategory = "data_exfiltration"
	CategoryLateralMovement            RiskCategory = "lateral_movement"
	CategoryInfrastructureModification RiskCategory = "infrastructure_modification"
	CategoryDefenseEvasion             RiskCategory = "defense_evasion"
)

// SubjectRef identifies an RBAC subject (User, Group, or ServiceAccount) and, when applicable, its namespace.
type SubjectRef struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// Key returns the canonical "Kind/[Namespace/]Name" identifier for use in maps and log output.
func (s SubjectRef) Key() string {
	if s.Namespace == "" {
		return fmt.Sprintf("%s/%s", s.Kind, s.Name)
	}
	return fmt.Sprintf("%s/%s/%s", s.Kind, s.Namespace, s.Name)
}

// ParseSubjectRef reads the "Kind/[Namespace/]Name" form that Key prints, so a
// subject copied from a finding ID, the CSV, or the HTML report can be given
// back to the tool. For a ServiceAccount, User, or Group, ParseSubjectRef(s.Key())
// returns s.
//
// The kind is not case-sensitive, and "sa" is a short form of ServiceAccount. A
// ServiceAccount needs a namespace. A User or a Group has none, and its name is
// everything after the first slash, because such a name can hold slashes (an IAM
// role ARN, an OIDC subject).
func ParseSubjectRef(value string) (SubjectRef, error) {
	const forms = "use ServiceAccount/<namespace>/<name>, User/<name>, or Group/<name>"
	value = strings.TrimSpace(value)
	kind, rest, found := strings.Cut(value, "/")
	if !found || rest == "" {
		return SubjectRef{}, fmt.Errorf("invalid subject %q: %s", value, forms)
	}
	switch strings.ToLower(kind) {
	case "serviceaccount", "sa":
		namespace, name, found := strings.Cut(rest, "/")
		if !found || namespace == "" || name == "" || strings.Contains(name, "/") {
			return SubjectRef{}, fmt.Errorf("invalid subject %q: a ServiceAccount is ServiceAccount/<namespace>/<name>", value)
		}
		return SubjectRef{Kind: "ServiceAccount", Namespace: namespace, Name: name}, nil
	case "user":
		return SubjectRef{Kind: "User", Name: rest}, nil
	case "group":
		return SubjectRef{Kind: "Group", Name: rest}, nil
	default:
		return SubjectRef{}, fmt.Errorf("invalid subject %q: unknown kind %q, %s", value, kind, forms)
	}
}

// ResourceRef identifies a Kubernetes object by kind, name, and optional namespace/APIGroup.
type ResourceRef struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	APIGroup  string `json:"api_group,omitempty"`
}

// Key returns the canonical "Kind/[Namespace/]Name" identifier for use in maps and log output.
func (r ResourceRef) Key() string {
	if r.Namespace == "" {
		return fmt.Sprintf("%s/%s", r.Kind, r.Name)
	}
	return fmt.Sprintf("%s/%s/%s", r.Kind, r.Namespace, r.Name)
}

// EscalationHop is one step in a privilege-escalation chain: who moved to whom, which permission enabled it, and why.
type EscalationHop struct {
	Step   int    `json:"step"`   // 1-indexed position in the chain
	Action string `json:"action"` // short action label, e.g. "pod_exec", "impersonate"
	// Technique is the stable rule identifier of the edge that enabled this hop
	// (e.g. "KUBE-PRIVESC-008", or the "KUBE-ESCAPE" family for pod host escapes).
	// It lets the correlation pass amplify only the findings that are the actual
	// edges of a chain, rather than every finding that merely shares the subject.
	Technique string `json:"technique,omitempty"`
	// Difficulty is carried through from the enabling edge so report consumers and
	// the path scorer can reason about the weakest link without re-walking the graph.
	// See EscalationEdge.Difficulty for the rating scale.
	Difficulty  string     `json:"difficulty,omitempty"`
	FromSubject SubjectRef `json:"from_subject"`
	ToSubject   SubjectRef `json:"to_subject"`
	Permission  string     `json:"permission"` // RBAC permission or condition that enables the hop
	Gains       string     `json:"gains"`      // human-readable description of what the attacker obtained
	// SourceBinding, SourceRole, and BindingNamespace are carried through from the
	// enabling edge so remediation can cut the right binding without re-walking the
	// graph. See EscalationEdge for the semantics, including what an empty value means.
	SourceBinding    string `json:"source_binding,omitempty"`
	SourceRole       string `json:"source_role,omitempty"`
	BindingNamespace string `json:"binding_namespace,omitempty"`
}
