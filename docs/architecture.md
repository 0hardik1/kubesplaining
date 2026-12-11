# Architecture

How Kubesplaining is wired internally. For *what* it does (rule library, install, usage), see the [README](../README.md). For the implementation roadmap, see [PLAN.md](../PLAN.md).

## The four-stage pipeline

```
┌───────────────┐    ┌───────────────┐    ┌───────────────┐    ┌───────────────┐
│  Connection   │ →  │  Collection   │ →  │   Analysis    │ →  │    Report     │
│  kubeconfig   │    │ snapshot.json │    │ 12 modules ∥  │    │  html/json/   │
│ / in-cluster  │    │ RBAC+workload │    │  findings[]   │    │   csv/sarif   │
└───────────────┘    └───────────────┘    └───────────────┘    └───────────────┘
```

The boundary that matters most: the **collector is the only thing that talks to the Kubernetes API**; analyzers consume `models.Snapshot` and never make network calls. That separation is what makes `download` → `scan --input-file` work for offline analysis.

## Stage 1 — Connection ([internal/connection/](../internal/connection/))

Resolves credentials in the standard client-go order: `--kubeconfig` flag → `KUBECONFIG` env → `~/.kube/config` → in-cluster service account. Also accepts direct `--api-server` + `--token` for audit scenarios. **Read-only access is sufficient** for the full analysis; no admission webhook registration, no CRD install, no pod creation.

## Stage 2 — Collection ([internal/collector/collector.go](../internal/collector/collector.go))

In parallel (capped by `--parallelism`), lists every supported resource kind and dumps them into a `models.Snapshot`:

- **RBAC** — Roles, ClusterRoles, RoleBindings, ClusterRoleBindings.
- **Workloads** — Pods, Deployments, DaemonSets, StatefulSets, Jobs, CronJobs.
- **Networking** — NetworkPolicies, Services, Ingresses.
- **Admission** — ValidatingWebhookConfigurations, MutatingWebhookConfigurations, ValidatingAdmissionPolicies, ValidatingAdmissionPolicyBindings.
- **Policy engines (CRDs, optional)** — Kyverno `(Cluster)Policy`, Gatekeeper `ConstraintTemplate`. Listed via the dynamic client when `Discovery().ServerGroups()` reports the API group is served; absent CRDs are not errors.
- **Identity** — ServiceAccounts, Secrets (metadata only — raw values are never read), ConfigMaps.
- **Platform** — Nodes, Namespaces.
- **Cryptography** ([internal/collector/crypto.go](../internal/collector/crypto.go)): one TLS handshake with the API endpoint (TLS version, key-exchange group, certificate chain) and a second one that tests the ML-KEM-1024 hybrid group, the ServiceAccount issuer keys from `/openid/v1/jwks`, cert-manager `Certificate` objects when the API group is served, and a summary of each public certificate in the named trust-bundle ConfigMaps and in APIService `caBundle` fields. A summary holds the algorithm, size, dates and fingerprint of a certificate, never the certificate. TLS Secrets are read only with `--pqc-inspect-tls-secrets`. All of these are best-effort: a failure is a warning in the snapshot.

Forbidden / Unauthorized errors are **downgraded to warnings**, not fatal — a partial snapshot still produces useful output. This matters in locked-down clusters where the scanning credential cannot list everything. NoMatch / NotFound errors (CRDs not installed for Kyverno or Gatekeeper, VAP not served on older clusters) are also recorded as warnings rather than `missing_permissions`, since the resource genuinely does not exist on the cluster.

The snapshot is a plain JSON file. `kubesplaining download` writes it; `kubesplaining scan --input-file` consumes it. This separation means you can capture a snapshot on a jumphost and analyze it offline, or diff snapshots over time.

## Stage 3 — Analysis ([internal/analyzer/engine.go](../internal/analyzer/engine.go))

The engine runs its modules **in parallel** against the snapshot (the canonical, ordered list is `DefaultModules` in [internal/analyzer/modules.go](../internal/analyzer/modules.go)). Each module implements the same interface:

```go
type Module interface {
    Name() string
    Analyze(ctx context.Context, snapshot models.Snapshot) ([]models.Finding, error)
}
```

The modules:

1. **rbac** — effective-permission aggregation via [`internal/permissions/`](../internal/permissions/), then pattern-matches against the technique database. Version-gated rules consult [`internal/kubeversion/`](../internal/kubeversion/): one tested predicate per CVE band, shared with the privesc graph so the flat finding and the edge behind it cannot disagree on which server versions are affected (today `KUBE-VERSION-CVE-2026-2270`, the StatefulSet + ControllerRevision confused deputy).
2. **podsec** — per-container / per-pod-template security context inspection.
3. **network** — NetworkPolicy coverage and weakness detection.
4. **admission** — webhook inventory, failurePolicy, bypass surface.
5. **secrets** — long-lived SA tokens, credential-like ConfigMap keys, CoreDNS tampering.
6. **serviceaccount** — default-SA risk, workload-mounted SA blast radius, DaemonSet amplification.
7. **certificates** — CertificateSigningRequest objects: who requested a client certificate, against which signer, and whether it was approved. The permission side of the same API (who *could* mint one) lives in **rbac** as `KUBE-PRIVESC-011` / `-024`; this module is the evidence side, and it never infers one from the other.
8. **pqc**: post-quantum readiness. It builds one inventory of the public-key algorithms in the snapshot ([`internal/analyzer/pqc/inventory.go`](../internal/analyzer/pqc/inventory.go)), gives each one a class from a policy table ([`policy.go`](../internal/analyzer/pqc/policy.go)), and reports the ones that need action. The Cryptography tab of the HTML report renders the same inventory, so the tab and the findings agree. The module emits one finding for a resource (a workload, an issuer, a namespace), because the dedupe stage below merges findings that share a rule and a resource. See [pqc.md](pqc.md).
9. **privesc** — **the differentiator.** Builds a directed graph where nodes are RBAC subjects plus nine sinks: `cluster_admin`, `system_masters`, `node_escape`, `kube_system_secrets`, `namespace_admin`, `token_mint`, `aws_iam_role`, `traffic_intercept` (a position on the wire for one or more Services), and `node_identity` (a kubelet client identity for any node name; traversable, fanning out through the Node authorizer's reach to the ServiceAccounts of pods on nodes). Control-plane backend namespaces, the namespaces hosting a webhook's or an APIService's Service, are derived from the collected configurations and make ordinary namespace grants there control-plane grants (`KUBE-PRIVESC-038`). Edges are labeled with the technique that enables the hop. Several edge families are controller-mediated rather than direct: the subject writes an object and a cluster-wide controller does the privileged work on its behalf (workload controllers stamping out pod templates, catalogued operators such as Flux, Argo CD, and cert-manager acting as confused deputies, and the version-gated CVE-2026-2270 edge where the StatefulSet controller creates a pod in a namespace the writer cannot touch). Runs BFS from every non-system subject (capped at `--max-privesc-depth`, default 5) and emits one finding per `(source, sink)` pair with the full hop-by-hop chain attached. A second pass then re-runs the search per source with the binding that granted the first hop banned; a route that still reaches the sink becomes the finding's `AlternateEscalationPath` plus the tag `privesc:survives-first-cut`, so the finding states whether its own recommended fix actually closes the route. Edges also declare the foothold they need at their source and the foothold they give at their destination (`models.Foothold`: acting as the subject's API identity, holding a presentable token for it, a shell in a ServiceAccount's existing pods, or a new pod created as it). BFS walks an edge only when the attacker holds a foothold it needs, so a minted token never reaches an existing pod's host escape; exec into a pod that mounts no API token gives the pod but not the ServiceAccount's RBAC; and impersonating a ServiceAccount, which acts as it but mints no token, does not reach its IRSA role. Exec edges also honor `resourceNames`, reaching only the pods a scoped grant can name.

After modules return, the engine post-processes the combined findings list:

1. **Admission-aware reweight** — for every pod-security finding, looks up the namespace's `pod-security.kubernetes.io/{enforce,audit,warn}` label in the snapshot via [`analyzer/admission/mitigation/`](../internal/analyzer/admission/mitigation/psa.go). When `enforce` would block the spec (e.g. `restricted` rejects `privileged: true`, `hostPath`, host namespaces; `baseline` rejects host namespaces and privileged containers), the stage either drops the finding (`--admission-mode=suppress`, default) or drops its severity by exactly one bucket via `models.Severity.Down()`, snaps the score to the new bucket's floor via `scoring.MinScoreForSeverity`, and tags it `admission:mitigated-psa-<level>` (`--admission-mode=attenuate`). Audit/warn-mode labels never suppress or attenuate — they tag findings as `admission:audit-psa-<level>` / `admission:warn-psa-<level>` so the report can flag "logged but not blocked." Counts surface on `models.AdmissionSummary` and are written to `admission-summary.json` alongside the findings file.
2. **Correlate** — bumps the score of any non-privesc finding whose `Subject` appears as the source of a privesc path, tagging it `chain:amplified` (see [`analyzer/correlate.go`](../internal/analyzer/correlate.go) and `scoring.ChainModifier`). Runs after admission so chain amplification builds on already-attenuated scores.
3. **Dedupe** — collapses cross-module duplicates keyed by `(RuleID, SubjectKey, ResourceKey)`, keeping the highest score and merging tags. Exception: a finding carrying a non-empty `EscalationPath` (only `privesc` populates one) keys on its own `Finding.ID` instead, since a chain is identified by its endpoints: two chains from one subject to different sinks are different findings, not duplicates.
4. **Threshold filter** via `scoring.AboveThreshold` (`--severity-threshold`).
5. **Stable sort** by severity rank → score → rule ID → title.

## Stage 4 — Report ([internal/report/](../internal/report/))

The same finding list is serialized into:

- **HTML** — self-contained (CSS/JS inlined via Go's `embed`), executive summary, per-module sections, severity counts, category breakdown, per-finding educational copy. Each tab after the one that opens first is written gzip-compressed (`internal/report/pack.go`) and unpacked by `report.js` in the browser, because the per-finding prose repeats: the file is about a tenth of the plain page.
- **JSON** — the raw `[]Finding` for programmatic consumption.
- **CSV** — triage-friendly, one row per finding.
- **SARIF** — for GitHub code scanning / IDE integration.

Educational copy in the HTML report (Glossary entries, Technique explainers, Category copy) is presentation-only and lives in [`internal/report/glossary.go`](../internal/report/glossary.go) — it is deliberately not on `models.Finding`, so JSON / CSV / SARIF stay clean and copy can iterate without re-running scans.

## Data Model ([internal/models/](../internal/models/))

- **`Snapshot`** — the cluster dump.
- **`Finding`** — the unit every analyzer emits. Carries `ID`, `RuleID`, Severity (CRITICAL/HIGH/MEDIUM/LOW/INFO), Score (0–10), Category, Subject/Resource references, Evidence (JSON blob), Remediation, References, Tags, and optionally an `EscalationPath`.
- **`SubjectRef`** / **`ResourceRef`** — canonical `Kind/[Namespace/]Name` identifiers.
- **`EscalationGraph`** / **`EscalationNode`** / **`EscalationEdge`** / **`EscalationPath`** / **`EscalationHop`** — the graph types consumed by the privesc module.

`Finding.ID` is a deterministic per-instance key (`RULE:ns:name`); `RuleID` is shared across instances of the same rule and is treated as a public surface — stable across releases, referenced from `findings.json`, the SARIF output, and the e2e assertions in `scripts/kind-e2e.sh`.

## Scoring ([internal/scoring/scorer.go](../internal/scoring/scorer.go))

The composite formula is:

```
score = base × exploitability × blast_radius + chain_modifier
```

`Compose(Factors{...})` clamps to `[0, 10]`. Where:

- `exploitability` is higher when the subject is a ServiceAccount *actually mounted by a pod* (the SA's credential is sitting on disk somewhere the attacker can already reach).
- `blast_radius` is higher for cluster-scoped rules and for subjects in `kube-system` or on a DaemonSet (token replicated to every node).
- `chain_modifier` comes from the privesc module's summed per-hop difficulty cost, not hop count: each hop costs `easy` 0.15, `moderate` 0.4, or `hard` 0.9 (`base − Σ cost`), and a chain drops one severity bucket when it contains at least one `hard` hop.

Most analyzers currently emit a hand-picked `Score` directly; the engine's correlation pass adds `ChainModifier` post-hoc. New rules should prefer populating the factor inputs over a fixed score so cross-module ordering stays meaningful.

## Access requirements

Kubesplaining needs **cluster-wide read** on the resource kinds listed under Stage 2. A suitable ClusterRole is a subset of the built-in `view` role plus `get`/`list` on RBAC objects and webhook configurations. Forbidden listings are recorded as `missing_permissions` warnings in the snapshot and do not abort the run; the affected modules just operate on a partial view.

For Phase 2's policy-engine detection, also grant `get`/`list` on:

- `validatingadmissionpolicies.admissionregistration.k8s.io` and `validatingadmissionpolicybindings.admissionregistration.k8s.io` (in-tree, GA in v1.30)
- `clusterpolicies.kyverno.io` and `policies.kyverno.io` (only required if Kyverno is installed)
- `constrainttemplates.templates.gatekeeper.sh` (only required if Gatekeeper is installed)

If RBAC is missing for one of these, the resource is recorded in `missing_permissions` and `KUBE-ADMISSION-NO-POLICY-ENGINE-001` may fire even though an engine is actually installed — grant access for accurate detection.

No admission webhooks, CRDs, or agent pods are installed. The tool is safe to point at production.

## Exclusions ([internal/exclusions/](../internal/exclusions/))

Exclusions are applied **after** analysis. `exclusions.Apply` walks each finding through the matcher; on a hit, the finding is dropped from the slice the report writer sees. The `standard` preset is auto-applied even without `--exclusions-file` so control-plane noise (kube-system, `system:*`, `kubeadm:*`) doesn't bury actionable findings; pass `--exclusions-preset=none` to opt out. User-supplied YAML loaded with `--exclusions-file` is merged on top of the preset rather than replacing it.

The full schema — `global` / `rbac` / `pod_security` / `network_policy` sections, glob semantics, evaluation order — is in [docs/exclusions.md](exclusions.md).

## What-if overlay ([internal/overlay/](../internal/overlay/))

`--overlay` and `--overlay-delete` change the snapshot in memory, between Stage 2 and Stage 3. `overlay.Apply` returns a copy of the snapshot with the manifests applied and the named objects removed, and the analyzers then run on that copy as they do on a collected snapshot. `paths --diff` runs the same query on the base snapshot and on the copy, and compares the two answers by finding ID.

Three properties matter for a correct answer:

- An overlay object replaces the whole object with the same kind, namespace, and name. It is not a merge. This is the state after `kubectl apply` of a complete manifest.
- The overlay applies only the kinds that the privilege-escalation graph reads directly (the four RBAC kinds, ServiceAccount, Namespace, Pod). It skips other kinds with a warning, because no controller runs to turn a Deployment into pods.
- A snapshot holds the rules that the API server copied into each aggregated ClusterRole (`admin`, `edit`, `view`). After a change to a ClusterRole, the overlay derives those rules again. It does this only for an aggregated role whose rules it can reproduce from the base snapshot. Each other aggregated role keeps its rules, and a warning names it, so a partial snapshot cannot make a path seem to close.
