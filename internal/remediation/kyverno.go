// Package remediation generates structured fix payloads (kubectl patches, Kyverno
// ValidatingPolicies, Gatekeeper ConstraintTemplates, RBAC diffs) that analyzers attach
// to findings via Finding.RemediationHint. Each generator is rule-keyed and pure: it
// takes a rule ID plus the finding context and returns raw YAML / JSON / diff text
// (or empty string when no mapping exists).
//
// This file owns the Kyverno policy mapping table and the pieces every Kyverno
// policy in this package shares.
//
// # Policy format
//
// Every Kyverno policy kubesplaining emits is a ValidatingPolicy
// (policies.kyverno.io/v1) with CEL expressions. Kyverno 1.20 removed the legacy
// kyverno.io/v1 ClusterPolicy: it refuses to create one and no longer enforces
// those already on the cluster. policies.kyverno.io/v1 is served from Kyverno 1.17
// on, so the same text works on 1.17 through 1.20.
//
// Pod policies match Pods and let Kyverno's autogen write the matching checks for
// Deployments, ReplicaSets, StatefulSets, DaemonSets, Jobs and CronJobs. Autogen
// rewrites "object.spec" to the controller's pod template, so pod expressions
// must reach the spec through "object.spec" and nothing else. On Kyverno 1.17
// and 1.18, autogen skips a policy that has a namespaceSelector, so there the
// policies that exclude system namespaces check Pods only; controllers' Pods are
// still checked when they are created.
package remediation

import (
	"strings"

	"github.com/0hardik1/kubesplaining/internal/hostpath"
	"github.com/0hardik1/kubesplaining/internal/models"
)

// ForKyverno returns a raw YAML Kyverno ValidatingPolicy that would prevent the
// configuration the finding flagged, if a mapping exists for ruleID. Returns an empty
// string when no policy template is defined (e.g. KUBE-PRIVESC-PATH-* rules don't map
// cleanly to admission policies — caller stores "" without surfacing it).
//
// Every emitted policy:
//   - sets validationActions: [Deny] (Kyverno blocks; not Audit)
//   - sets failurePolicy: Fail (no silent webhook fallback)
//   - turns background evaluation on (reports pre-existing offenders), except
//     where a policy says otherwise
//   - for pod rules, excludes built-in namespaces (kube-system, kube-public,
//     kube-node-lease, kyverno) so the policy doesn't break the cluster
//     components that legitimately need the flagged feature
//   - for pod rules, checks Pods and, through autogen, the pod templates of
//     Deployments, ReplicaSets, StatefulSets, DaemonSets, Jobs and CronJobs
//
// The finding parameter is reserved for future per-finding customization (e.g.
// allowlisting the offender's namespace into the policy); today the policy bodies
// are static templates so the parameter is accepted but only used where a Sprintf
// would meaningfully tailor the output.
func ForKyverno(ruleID string, _ models.Finding) string {
	if policy, ok := kyvernoPolicyByRuleID[ruleID]; ok {
		return policy
	}
	return ""
}

// kyvernoPolicyByRuleID maps a rule identifier to its raw YAML ValidatingPolicy text.
// Keep alphabetically grouped by rule ID prefix; each policy is one document (no
// `---` separators) so the HTML report's <pre> renders cleanly.
var kyvernoPolicyByRuleID = map[string]string{
	"KUBE-CONTAINERD-SOCKET-001": kyvernoBlockHostPathContainerdSock,
	"KUBE-ESCAPE-001":            kyvernoDisallowPrivileged,
	"KUBE-ESCAPE-002":            kyvernoDisallowHostPID,
	"KUBE-ESCAPE-003":            kyvernoDisallowHostNetwork,
	"KUBE-ESCAPE-004":            kyvernoDisallowHostIPC,
	"KUBE-ESCAPE-005":            kyvernoBlockHostPathDockerSock,
	"KUBE-ESCAPE-006":            kyvernoBlockHostPathRoot,
	"KUBE-ESCAPE-008":            kyvernoBlockHostPathVarLog,
	"KUBE-HOSTPATH-001":          kyvernoDisallowHostPath,
	"KUBE-IMAGE-LATEST-001":      kyvernoDisallowLatestTag,
	"KUBE-PODSEC-APE-001":        kyvernoDisallowAllowPrivilegeEscalation,
	"KUBE-PODSEC-PROCMOUNT-001":  kyvernoDisallowUnmaskedProcMount,
	"KUBE-PODSEC-READONLY-001":   kyvernoRequireReadOnlyRootFilesystem,
	"KUBE-PODSEC-ROOT-001":       kyvernoDisallowRunAsRoot,
	"KUBE-PODSEC-SECCOMP-001":    kyvernoRequireSeccompProfile,
	"KUBE-RBAC-OVERBROAD-001":    kyvernoBlockClusterAdminBinding,
}

// kyvernoEnforce is the start of every policy's spec: deny at admission, and fail
// closed when the webhook cannot be reached.
const kyvernoEnforce = `  validationActions:
  - Deny
  failurePolicy: Fail
`

// kyvernoBackground reports resources that already break the policy when it is
// installed. It is Kyverno's default, spelled out so the policy says what it does.
const kyvernoBackground = `  evaluation:
    background:
      enabled: true
`

// kyvernoPodMatch matches Pods on create and update, and asks autogen to write the
// same checks for the pod-bearing controllers. Autogen only runs when the match
// has exactly this one rule for core/v1 pods, so do not add kinds here.
// ReplicationControllers have no autogen target; their Pods are still checked.
const kyvernoPodMatch = `  autogen:
    podControllers:
      controllers:
      - cronjobs
      - daemonsets
      - deployments
      - jobs
      - replicasets
      - statefulsets
  matchConstraints:
    resourceRules:
    - apiGroups:
      - ""
      apiVersions:
      - v1
      operations:
      - CREATE
      - UPDATE
      resources:
      - pods
`

// kyvernoExcludeSystemNamespaces goes right after a matchConstraints block so
// kube-system, kube-public, kube-node-lease and kyverno itself stay reachable.
// Without this, a strict policy can brick the cluster (CNI / kube-proxy / coredns
// legitimately need hostNetwork etc.). The kubernetes.io/metadata.name label is
// set on every namespace by the API server.
const kyvernoExcludeSystemNamespaces = `    namespaceSelector:
      matchExpressions:
      - key: kubernetes.io/metadata.name
        operator: NotIn
        values:
        - kube-system
        - kube-public
        - kube-node-lease
        - kyverno
`

// kyvernoPodPolicy is kyvernoPodMatch followed by kyvernoExcludeSystemNamespaces,
// the match every pod-targeting podsec policy uses.
const kyvernoPodPolicy = kyvernoPodMatch + kyvernoExcludeSystemNamespaces

// kyvernoContainersVariable defines variables.containers as every container of the
// Pod: regular, init and ephemeral.
const kyvernoContainersVariable = `  variables:
  - name: containers
    expression: >-
      object.spec.containers +
      object.spec.?initContainers.orValue([]) +
      object.spec.?ephemeralContainers.orValue([])
`

// kyvernoPolicyHeader renders apiVersion, kind and metadata. description is
// folded YAML text whose lines after the first are indented by six spaces; the
// "Generated by kubesplaining for <ruleID>." sentence is appended to it.
func kyvernoPolicyHeader(name, title, category, severity, description, ruleID string) string {
	return `apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: ` + name + `
  annotations:
    policies.kyverno.io/title: ` + title + `
    policies.kyverno.io/category: ` + category + `
    policies.kyverno.io/severity: ` + severity + `
    policies.kyverno.io/description: >-
      ` + description + ` Generated by kubesplaining for ` + ruleID + `.
spec:
`
}

// --- Privileged / host-namespace policies ---

var kyvernoDisallowPrivileged = kyvernoPolicyHeader("disallow-privileged-containers",
	"Disallow privileged containers", "Pod Security Standards (Baseline)", "critical",
	`Privileged containers disable nearly all container isolation. A privileged
      container can mount the host filesystem, load kernel modules, and access
      every device.`, "KUBE-ESCAPE-001") +
	kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + kyvernoContainersVariable + `  validations:
  - expression: >-
      variables.containers.all(c,
      !c.?securityContext.?privileged.orValue(false))
    message: Privileged containers are not allowed.
`

var kyvernoDisallowHostNetwork = kyvernoHostNamespacePolicy("disallow-host-network",
	"Disallow hostNetwork", "high", "hostNetwork",
	`hostNetwork=true shares the host's network namespace with the pod, which
      bypasses NetworkPolicy and exposes node-local services (kubelet 10250,
      etcd peers).`, "KUBE-ESCAPE-003")

var kyvernoDisallowHostPID = kyvernoHostNamespacePolicy("disallow-host-pid",
	"Disallow hostPID", "critical", "hostPID",
	`hostPID=true lets a container see every process on the node. With CAP_SYS_PTRACE
      (often default) the container can attach to and read memory of node-level
      processes like kubelet.`, "KUBE-ESCAPE-002")

var kyvernoDisallowHostIPC = kyvernoHostNamespacePolicy("disallow-host-ipc",
	"Disallow hostIPC", "high", "hostIPC",
	`hostIPC=true shares the host's IPC namespace, exposing semaphores, message
      queues, and shared memory used by node services.`, "KUBE-ESCAPE-004")

// kyvernoHostNamespacePolicy renders a policy that rejects field=true in the pod spec.
func kyvernoHostNamespacePolicy(name, title, severity, field, description, ruleID string) string {
	return kyvernoPolicyHeader(name, title, "Pod Security Standards (Baseline)", severity, description, ruleID) +
		kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + `  validations:
  - expression: "!object.spec.?` + field + `.orValue(false)"
    message: ` + field + ` is not allowed.
`
}

// --- hostPath policies ---
//
// Generic hostPath rejection (KUBE-HOSTPATH-001) is the broad catch-all. The four
// "specific dangerous mount" rules (KUBE-ESCAPE-005/006/008, KUBE-CONTAINERD-SOCKET-001)
// each emit a targeted deny so an operator who wants to allow most hostPath mounts but
// block the truly dangerous ones can apply just those four without the generic deny.

var kyvernoDisallowHostPath = kyvernoPolicyHeader("disallow-host-path",
	"Disallow hostPath volumes", "Pod Security Standards (Baseline)", "high",
	`hostPath volumes mount node directories into the container, which is a common
      escape primitive. Use emptyDir, PVC, or projected volumes instead.`, "KUBE-HOSTPATH-001") +
	kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + `  validations:
  - expression: "!object.spec.?volumes.orValue([]).exists(v, has(v.hostPath))"
    message: hostPath volumes are not allowed.
`

// The four targeted policies below match the hostPath however the manifest
// spells it. The kubelet hands the path to the runtime as written and the
// kernel resolves it, so "/var/run//docker.sock", "/run/docker.sock" and
// "/var/log/" mount the same thing as the usual spelling; the podsec analyzer
// already flags them through hostpath.Canonical. Each policy tests the path
// with CEL's matches() against hostpath.SpellingPattern, which matches
// exactly the spellings Canonical folds into the rule's path. ".." segments
// are not matched: the API server rejects them before validating webhooks run.

var (
	kyvernoBlockHostPathRoot = kyvernoBlockHostPath(hostPathPolicy{
		name:      "block-host-path-root",
		title:     "Block hostPath / mount",
		severity:  "critical",
		canonical: "/",
		shown:     "/",
		ruleID:    "KUBE-ESCAPE-006",
		description: `Mounting the node root filesystem ("/") gives the container read/write access
      to every node file, including kubelet credentials and the static-pod
      manifest directory.`,
	})

	kyvernoBlockHostPathDockerSock = kyvernoBlockHostPath(hostPathPolicy{
		name:      "block-host-path-docker-sock",
		title:     "Block hostPath docker.sock",
		severity:  "critical",
		canonical: "/run/docker.sock",
		shown:     "/var/run/docker.sock",
		ruleID:    "KUBE-ESCAPE-005",
		description: `Mounting /var/run/docker.sock hands the container the Docker daemon's API,
      which is equivalent to root on the node.`,
	})

	kyvernoBlockHostPathContainerdSock = kyvernoBlockHostPath(hostPathPolicy{
		name:      "block-host-path-containerd-sock",
		title:     "Block hostPath containerd.sock",
		severity:  "critical",
		canonical: "/run/containerd/containerd.sock",
		shown:     "/var/run/containerd/containerd.sock",
		ruleID:    "KUBE-CONTAINERD-SOCKET-001",
		description: `Mounting /var/run/containerd/containerd.sock hands the container the
      containerd CRI socket, which is equivalent to root on the node (can pull
      images, create containers, exec into host pods).`,
	})

	kyvernoBlockHostPathVarLog = kyvernoBlockHostPath(hostPathPolicy{
		name:      "block-host-path-var-log",
		title:     "Block hostPath /var/log",
		severity:  "high",
		canonical: "/var/log",
		shown:     "/var/log",
		ruleID:    "KUBE-ESCAPE-008",
		description: `Mounting /var/log exposes container logs that may contain ServiceAccount
      tokens, kubelet logs, and audit logs. A symlink swap from inside the
      container can lure the kubelet into reading arbitrary host files.`,
	})
)

// hostPathPolicy describes one targeted hostPath deny policy.
type hostPathPolicy struct {
	name        string // policy name
	title       string
	severity    string
	canonical   string // path in hostpath.Canonical form
	shown       string // path as the message and description name it
	ruleID      string
	description string // folded YAML lines, indented by six spaces after the first
}

// kyvernoBlockHostPath renders a hostPathPolicy as a ValidatingPolicy.
func kyvernoBlockHostPath(p hostPathPolicy) string {
	shown, spellings := p.shown, `repeated slashes, "." segments and a trailing slash`
	if p.shown != p.canonical {
		shown += " or " + p.canonical
	}
	if strings.HasPrefix(p.canonical, "/run/") {
		spellings = `repeated slashes, "." segments, a trailing slash, and /run in
      place of /var/run`
	}
	description := p.description + ` The policy
      matches the path however it is written: ` + spellings + `.`
	return kyvernoPolicyHeader(p.name, p.title, "Pod Security Standards (Restricted)", p.severity, description, p.ruleID) +
		kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + `  validations:
  - expression: >-
      !object.spec.?volumes.orValue([]).exists(v, has(v.hostPath) &&
      v.hostPath.path.matches('` + hostpath.SpellingPattern(p.canonical) + `'))
    message: hostPath ` + shown + ` is not allowed, however the path is written.
`
}

// --- SecurityContext hardening policies ---

var kyvernoDisallowAllowPrivilegeEscalation = kyvernoPolicyHeader("disallow-allow-privilege-escalation",
	"Disallow allowPrivilegeEscalation", "Pod Security Standards (Restricted)", "high",
	`allowPrivilegeEscalation=true (the default) lets a process gain more
      privileges than its parent via setuid/setcap binaries. Restricted PSS
      requires this be false on every container.`, "KUBE-PODSEC-APE-001") +
	kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + kyvernoContainersVariable + `  validations:
  - expression: >-
      variables.containers.all(c,
      c.?securityContext.?allowPrivilegeEscalation.orValue(true) == false)
    message: allowPrivilegeEscalation must be set to false on every container.
`

// kyvernoDisallowRunAsRoot follows the PSS restricted rule: a container's own
// runAsNonRoot wins, and the pod-level value applies where the container leaves
// it unset.
var kyvernoDisallowRunAsRoot = kyvernoPolicyHeader("disallow-run-as-root",
	"Disallow containers running as root", "Pod Security Standards (Restricted)", "medium",
	`Containers should not run as UID 0. Set runAsNonRoot=true at the pod level
      or on every container; a container-level value overrides the pod-level
      one.`, "KUBE-PODSEC-ROOT-001") +
	kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + kyvernoContainersVariable + `  validations:
  - expression: >-
      variables.containers.all(c,
      c.?securityContext.?runAsNonRoot.orValue(
      object.spec.?securityContext.?runAsNonRoot.orValue(false)))
    message: runAsNonRoot must be true for every container, at the pod level or on the container.
`

var kyvernoRequireReadOnlyRootFilesystem = kyvernoPolicyHeader("require-read-only-root-filesystem",
	"Require readOnlyRootFilesystem", "Pod Security Standards (Restricted)", "medium",
	`A writable root filesystem lets an attacker drop binaries, modify config,
      and persist across restarts. Set readOnlyRootFilesystem=true and mount
      tmpfs/emptyDir for /tmp and any other writable path.`, "KUBE-PODSEC-READONLY-001") +
	kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + kyvernoContainersVariable + `  validations:
  - expression: >-
      variables.containers.all(c,
      c.?securityContext.?readOnlyRootFilesystem.orValue(false))
    message: readOnlyRootFilesystem must be set to true on every container.
`

// kyvernoRequireSeccompProfile follows the PSS restricted rule: each container's
// effective profile (its own, else the pod's) must be RuntimeDefault or Localhost.
var kyvernoRequireSeccompProfile = kyvernoPolicyHeader("require-seccomp-profile",
	"Require seccomp profile (RuntimeDefault or Localhost)", "Pod Security Standards (Restricted)", "medium",
	`Unconfined or missing seccomp profile leaves the full syscall surface
      exposed. Restricted PSS requires either RuntimeDefault or Localhost at the
      pod or container level, and no container may override it with
      Unconfined.`, "KUBE-PODSEC-SECCOMP-001") +
	kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + kyvernoContainersVariable + `  validations:
  - expression: >-
      variables.containers.all(c,
      c.?securityContext.?seccompProfile.?type.orValue(
      object.spec.?securityContext.?seccompProfile.?type.orValue(''))
      in ['RuntimeDefault', 'Localhost'])
    message: seccompProfile.type must be RuntimeDefault or Localhost for every container, at the pod level or on the container.
`

var kyvernoDisallowUnmaskedProcMount = kyvernoPolicyHeader("disallow-unmasked-proc-mount",
	"Disallow procMount=Unmasked", "Pod Security Standards (Restricted)", "high",
	`procMount=Unmasked exposes the full /proc inside the container, including
      paths the runtime would normally mask (e.g. /proc/kcore, /proc/sysrq-trigger).
      Only Default is allowed.`, "KUBE-PODSEC-PROCMOUNT-001") +
	kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + kyvernoContainersVariable + `  validations:
  - expression: >-
      variables.containers.all(c,
      c.?securityContext.?procMount.orValue('Default') == 'Default')
    message: procMount=Unmasked is not allowed; use Default.
`

// --- Image-tag policy ---

// kyvernoDisallowLatestTag looks for the tag in the last path segment of the
// image reference, so a registry port ("registry:5000/app") is not taken for a
// tag. A digest ("@sha256:...") pins the image whatever the tag.
var kyvernoDisallowLatestTag = kyvernoPolicyHeader("disallow-latest-tag",
	"Disallow :latest and untagged images", "Best Practices", "low",
	`Mutable tags like :latest (or no tag) defeat the audit trail and let a
      compromised registry silently roll a new image into the pod on every
      restart. Pin to an immutable tag or a digest.`, "KUBE-IMAGE-LATEST-001") +
	kyvernoEnforce + kyvernoBackground + kyvernoPodPolicy + kyvernoContainersVariable + `  validations:
  - expression: >-
      variables.containers.all(c, c.image.contains('@') ||
      !c.image.endsWith(':latest'))
    message: Image tag :latest is not allowed. Pin to an immutable tag or digest.
  - expression: >-
      variables.containers.all(c, c.image.contains('@') ||
      c.image.substring(c.image.lastIndexOf('/') + 1).contains(':'))
    message: Image must include a tag or digest.
`

// --- RBAC policy ---
//
// Kyverno cannot un-bind an existing ClusterRoleBinding from inside an admission
// webhook (the binding is already in place when a workload tries to assume the
// SA), but it CAN block future ClusterRoleBindings that grant cluster-admin (the
// "cluster-admin" ClusterRole or "*" verbs on "*" resources). This policy covers
// the future-creation half; the kubectl-patch generator in slot #17 covers the
// already-installed half by emitting a `kubectl delete` for the offending binding.
//
// A ValidatingPolicy cannot look up the requester's role bindings, so the
// requester exemption is the system:masters group (the kubeadm / cloud-provider
// break-glass group) rather than "anyone already bound to cluster-admin".

var kyvernoBlockClusterAdminBinding = kyvernoPolicyHeader("block-cluster-admin-bindings",
	"Block (Cluster)RoleBindings to cluster-admin", "RBAC Best Practices", "critical",
	`A binding to the cluster-admin ClusterRole grants its subjects unrestricted
      access to every resource in every namespace. Outside of bootstrap, no
      service account or user should hold cluster-admin. Members of the
      system:masters group are exempt so the cluster can still be recovered.`, "KUBE-RBAC-OVERBROAD-001") +
	kyvernoEnforce + `  evaluation:
    background:
      enabled: false
  matchConstraints:
    resourceRules:
    - apiGroups:
      - rbac.authorization.k8s.io
      apiVersions:
      - v1
      operations:
      - CREATE
      - UPDATE
      resources:
      - clusterrolebindings
      - rolebindings
    namespaceSelector:
      matchExpressions:
      - key: kubernetes.io/metadata.name
        operator: NotIn
        values:
        - kube-system
  matchConditions:
  - name: requester-is-not-system-masters
    expression: "!('system:masters' in request.userInfo.groups)"
  validations:
  - expression: "object.roleRef.name != 'cluster-admin'"
    message: Bindings to the cluster-admin ClusterRole are not allowed.
`
