package privesc

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/hostpath"
	"github.com/0hardik1/kubesplaining/internal/kubeversion"
	"github.com/0hardik1/kubesplaining/internal/models"
	"github.com/0hardik1/kubesplaining/internal/permissions"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

const (
	sinkClusterAdmin         = "sink:cluster_admin"
	sinkKubeSystemSecrets    = "sink:kube_system_secrets"
	sinkNodeEscape           = "sink:node_escape"
	sinkSystemMasters        = "sink:system_masters"
	sinkTokenMint            = "sink:token_mint"
	sinkTrafficIntercept     = "sink:traffic_intercept"
	sinkNamespaceAdminPrefix = "sink:namespace_admin:"
)

// nodeID returns the canonical graph-node ID for a subject.
func nodeID(ref models.SubjectRef) string {
	return "subject:" + ref.Key()
}

// BuildGraph constructs the privilege-escalation graph: subjects become nodes,
// sensitive outcomes become sinks, and permissions or pod escape conditions become edges.
func BuildGraph(snapshot models.Snapshot) *models.EscalationGraph {
	graph := &models.EscalationGraph{
		Nodes: map[string]*models.EscalationNode{},
	}

	addSink(graph, sinkClusterAdmin, models.TargetClusterAdmin)
	addSink(graph, sinkKubeSystemSecrets, models.TargetKubeSystemSecrets)
	addSink(graph, sinkNodeEscape, models.TargetNodeEscape)
	addSink(graph, sinkSystemMasters, models.TargetSystemMasters)
	addSink(graph, sinkTokenMint, models.TargetTokenMint)
	addSink(graph, sinkTrafficIntercept, models.TargetTrafficIntercept)
	addNodeIdentitySink(graph)

	subjectsByNs := serviceAccountsByNamespace(snapshot)
	podSAsByNs := podServiceAccountsByNamespace(snapshot)
	podSAsByName := podServiceAccountsByPodName(snapshot)
	tokenMounted := serviceAccountsWithAPIToken(snapshot)

	privilegedNamespaces := namespacesAllowingPrivileged(snapshot)
	admitsPrivileged := namespacesAdmittingPrivileged(snapshot)
	impersonableUsers := boundUsers(snapshot)
	impersonableGroups := boundGroups(snapshot)
	workloads := updatableWorkloads(snapshot)
	// CVE-2026-2270 is version-gated: only build the StatefulSet confused-deputy
	// edges when the server version falls in the affected band, so patched clusters
	// (and manifests scanned with no server version) stay quiet.
	statefulSetDeputyVuln := kubeversion.StatefulSetControllerRevisionDeputy(snapshot.Metadata.ClusterVersion)

	effective := permissions.Aggregate(snapshot)
	for _, perms := range effective {
		ensureSubjectNode(graph, perms.Subject)
		for _, rule := range perms.Rules {
			addEdgesForRule(graph, perms.Subject, rule, subjectsByNs, podSAsByNs, podSAsByName, tokenMounted, impersonableUsers, impersonableGroups)
		}
		// Correlation edges that need the subject's full rule set at once
		// (two RBAC verbs held together), rather than one rule at a time.
		// addRBACWriteEdges stays first: its two edges used to be emitted from
		// addEdgesForRule, ahead of every correlation edge, and BFS breaks ties on
		// the order edges leaving a node were inserted.
		addRBACWriteEdges(graph, perms.Subject, perms.Rules, snapshot.Resources.ClusterRoles)
		addSecretMintEdge(graph, perms.Subject, perms.Rules)
		addNodeMigrateEdge(graph, perms.Subject, perms.Rules)
		addPrivilegedPodCreateEdges(graph, perms.Subject, perms.Rules, privilegedNamespaces)
		addMutatingPolicyEdge(graph, perms.Subject, perms.Rules, privilegedNamespaces)
		// These two stay last of the per-subject builders: addCSRApprovalEdge used to
		// run in a pass after the whole loop, and BFS breaks ties on the order edges
		// leaving a node were inserted. Keeping it last preserves which route to
		// system:masters is reported as primary for a subject that also holds
		// `impersonate groups`, and keeping the signing edge after it does the same
		// for a subject that holds both certificates-API primitives.
		addCSRApprovalEdge(graph, perms.Subject, perms.Rules)
		addCSRSignEdge(graph, perms.Subject, perms.Rules)
		// After the CSR builders, so nothing above changes position. Its edges reach
		// the same ServiceAccounts as pod creation, and a pod edge inserted first
		// stays the reported route when a subject holds both grants.
		addWorkloadEdges(graph, perms.Subject, perms.Rules, subjectsByNs, workloads, privilegedNamespaces, admitsPrivileged)
		// After the pod and workload edges: the flip is a two-write detour into a
		// namespace PSA locks down, so a direct route into an unrestricted namespace,
		// when the subject has one, stays the reported one.
		addNamespaceLabelFlipEdges(graph, perms.Subject, perms.Rules, snapshot.Resources.Namespaces, workloads)
		addPodStatusInterceptEdges(graph, perms.Subject, perms.Rules, snapshot)
		addBackendEdges(graph, perms.Subject, perms.Rules, snapshot, workloads, privilegedNamespaces)
		addNodeIdentityEdges(graph, perms.Subject, perms.Rules, snapshot)
		// Last of the per-subject builders, and only on an affected server version.
		// Its edges are `hard` cross-namespace routes, so keeping them last lets any
		// cheaper direct route a subject also holds win BFS ties.
		if statefulSetDeputyVuln {
			addStatefulSetDeputyEdges(graph, perms.Subject, perms.Rules, subjectsByNs, privilegedNamespaces)
		}
	}

	// Runs after the per-subject loop so every namespace-admin sink that any
	// subject reaches already exists as a node.
	addNamespaceAdminTokenTheftEdges(graph, subjectsByNs)
	// The node_identity sink fans out to the ServiceAccounts whose pods a node
	// identity can mint tokens for; it needs the full node set, so it runs here.
	addNodeIdentityFanOut(graph, snapshot, tokenMounted)

	// Confused-deputy bridges need every controller SA node to already exist, and a
	// controller holding no RBAC of its own never appears in permissions.Aggregate.
	// Materialize every known ServiceAccount first, then bridge in a second pass.
	for _, refs := range subjectsByNs {
		for _, ref := range refs {
			ensureSubjectNode(graph, ref)
		}
	}
	deputies := activeDeputies(graph, snapshot)
	prometheusServers := prometheusServerAccounts(snapshot, tokenMounted)
	for _, perms := range effective {
		addConfusedDeputyEdges(graph, perms.Subject, perms.Rules, deputies, subjectsByNs, privilegedNamespaces, prometheusServers)
	}

	for _, pod := range snapshot.Resources.Pods {
		addPodEscapeEdges(graph, pod)
	}

	for _, binding := range snapshot.Resources.ClusterRoleBindings {
		if binding.RoleRef.Kind != "ClusterRole" || binding.RoleRef.Name != "cluster-admin" {
			continue
		}
		for _, subject := range binding.Subjects {
			ref := subjectRef(subject, "")
			if ref.Name == "" {
				continue
			}
			ensureSubjectNode(graph, ref)
			addEdge(graph, nodeID(ref), sinkClusterAdmin, &models.EscalationEdge{
				Technique:   "KUBE-RBAC-OVERBROAD-001",
				Action:      "bound_to_cluster_admin",
				Permission:  "cluster-admin",
				Description: fmt.Sprintf("bound to cluster-admin via %s", binding.Name),
				// This loop walks ClusterRoleBindings directly and already emits one
				// edge per binding, so two bindings to cluster-admin produce two
				// parallel edges. That is exactly the shape the cut-resilient pass
				// needs to prove that cutting one binding changes nothing.
				SourceBinding: binding.Name,
				SourceRole:    binding.RoleRef.Name,
			})
		}
	}

	addControlPlaneEscapeEdges(graph, snapshot)
	// After the control-plane continuation, so its direct edges to system_masters
	// and token_mint stay first among node_escape's outbound edges.
	addNodeTokenHarvestEdges(graph, snapshot)

	addCloudEdges(graph, snapshot)

	addImplicitGroupMembershipEdges(graph)

	return graph
}

// addEdgesForRule inspects one aggregated RBAC rule and emits the graph edges it enables (to sinks or to impersonable subjects).
func addEdgesForRule(
	graph *models.EscalationGraph,
	subject models.SubjectRef,
	rule permissions.EffectiveRule,
	subjectsByNs map[string][]models.SubjectRef,
	podSAsByNs map[string][]models.SubjectRef,
	podSAsByName map[string]map[string]models.SubjectRef,
	tokenMounted map[string]bool,
	impersonableUsers []models.SubjectRef,
	impersonableGroups []models.SubjectRef,
) {
	from := nodeID(subject)
	clusterScope := rule.Namespace == ""

	// add stamps binding provenance from the rule that justified the edge before
	// delegating to addEdge. Every edge in this function derives from exactly one
	// aggregated RBAC rule, so provenance is unambiguous here; builders outside this
	// function stamp it themselves or deliberately leave it empty.
	add := func(to string, edge *models.EscalationEdge) {
		edge.SourceBinding = rule.SourceBinding
		edge.SourceRole = rule.SourceRole
		edge.BindingNamespace = rule.Namespace
		addEdge(graph, from, to, edge)
	}

	if isFullWildcardRule(rule) {
		add(sinkClusterAdmin, &models.EscalationEdge{
			Technique:   "KUBE-PRIVESC-017",
			Action:      "wildcard_permission",
			Permission:  "*:*:*",
			Description: "wildcard verbs on wildcard resources in wildcard API groups",
		})
		return
	}

	// modify_role_binding (KUBE-PRIVESC-010) and bind_or_escalate (KUBE-PRIVESC-009)
	// used to be emitted here, one rule at a time. They are conjunctions of two verbs
	// that a subject can hold through two different bindings, which a per-rule pass
	// cannot see, so they moved to addRBACWriteEdges. See that function for why
	// either verb alone predicts a write the API server refuses.

	// impersonate users/groups: users and groups are not namespaced K8s objects, so a RoleBinding
	// granting these verbs is dead RBAC (the authorizer never lets it succeed). Only emit
	// edges for cluster-scoped grants.
	//
	// The apiserver authorizes every impersonated name on its own: Impersonate-Group: X
	// is checked as `impersonate groups` with name X (WithImpersonation in
	// k8s.io/apiserver/pkg/endpoints/filters/impersonation), so resourceNames decides
	// which groups a grant reaches. `groups` reaches cluster-admin from the grant alone
	// when it can name system:masters, and soundly: the apiserver hard-codes that group
	// as authorized for every operation, and it is impersonable whether or not any
	// binding in the snapshot mentions it. An unscoped grant can name it, and so can a
	// grant whose resourceNames list it. A grant scoped to other groups cannot, and
	// gets one impersonate_group edge per named group instead (below).
	//
	// Known gap: the apiserver refuses Impersonate-Group (and Impersonate-Uid and
	// Impersonate-Extra-*) on a request that does not also carry Impersonate-User
	// (buildImpersonationRequests in the same package), and that user is authorized
	// separately. These group edges therefore also assume the subject can impersonate
	// some user or ServiceAccount. That conjunction is not modeled yet.
	impersonateGroups := clusterScope && matchesResourceVerb(rule, []string{"groups"}, []string{"impersonate"})
	reachesMasters := impersonateGroups && (!rule.NameScoped() || slices.Contains(rule.ResourceNames, groupSystemMasters))
	if reachesMasters {
		description := "can impersonate any group, including system:masters"
		if rule.NameScoped() {
			description = "can impersonate the system:masters group"
		}
		add(sinkClusterAdmin, &models.EscalationEdge{
			Technique:   "KUBE-PRIVESC-008",
			Action:      "impersonate",
			Permission:  verbResource(rule, "groups"),
			Description: description,
		})
	}

	// `users` is worth exactly what the users it reaches are worth, so it gets
	// per-target edges and lets BFS decide, rather than a blanket cluster-admin edge.
	// There is no hard-coded privileged username the way system:masters is a
	// hard-coded privileged group: a username carries only what some binding gave it.
	// On a kubeadm cluster the admin identity is not a username at all (admin.conf's
	// kubernetes-admin holds the group kubeadm:cluster-admins since 1.29, and
	// O=system:masters before that), so a cluster can hold zero privileged User
	// subjects, and there this grant escalates nothing.
	//
	// Impersonating a ServiceAccount does not launder around this: the apiserver
	// splits an Impersonate-User header carrying the `system:serviceaccount:` prefix
	// into a ServiceAccount impersonation request and authorizes it against
	// `serviceaccounts`, not `users`. Holding `impersonate users` alone does not
	// authorize impersonating an SA.
	if clusterScope && matchesResourceVerb(rule, []string{"users"}, []string{"impersonate"}) {
		for _, target := range impersonationTargets(rule, impersonableUsers) {
			if target.Key() == subject.Key() {
				continue
			}
			ensureSubjectNode(graph, target)
			add(nodeID(target), &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-008",
				Action:      "impersonate_user",
				Permission:  verbResource(rule, "users"),
				Description: fmt.Sprintf("can impersonate User %s", target.Name),
			})
		}
	}

	if reachesMasters {
		add(sinkSystemMasters, &models.EscalationEdge{
			Technique:   "KUBE-PRIVESC-008",
			Action:      "impersonate_system_masters",
			Permission:  verbResource(rule, "groups"),
			Description: "can impersonate the system:masters group, bypassing all RBAC",
		})
	}

	// A name-scoped `impersonate groups` grant reaches the groups it names and no
	// others. Like `users`, a group other than system:masters is worth what some
	// binding gave it, so each named group a binding mentions gets its own edge
	// (boundGroups) and BFS decides whether it leads anywhere. These edges are emitted
	// after the system:masters pair so a grant that names system:masters as well keeps
	// the direct route as its reported one.
	if impersonateGroups && rule.NameScoped() {
		for _, target := range impersonationTargets(rule, impersonableGroups) {
			if target.Key() == subject.Key() {
				continue
			}
			ensureSubjectNode(graph, target)
			add(nodeID(target), &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-008",
				Action:      "impersonate_group",
				Permission:  verbResource(rule, "groups"),
				Description: fmt.Sprintf("can impersonate Group %s", target.Name),
			})
		}
	}

	// impersonate serviceaccounts: an unscoped cluster-scoped grant reaches any SA
	// cluster-wide (including kube-system controllers), so we treat that as
	// cluster-admin. Every other shape gets per-target edges so multi-hop chains can
	// still surface a real path if one of the reachable SAs reaches a sink:
	//
	//   - Namespace-scoped grants only reach SAs in the binding's namespace.
	//   - Name-scoped grants only reach SAs whose name is listed. The apiserver checks
	//     Impersonate-User: system:serviceaccount:ns:name as `impersonate
	//     serviceaccounts` with name `name` in namespace ns, so a ClusterRole's
	//     resourceNames apply in every namespace: a cluster-scoped grant naming "ci"
	//     reaches every ServiceAccount called "ci", in any namespace, and nothing else.
	if matchesResourceVerb(rule, []string{"serviceaccounts"}, []string{"impersonate"}) {
		if clusterScope && !rule.NameScoped() {
			add(sinkClusterAdmin, &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-008",
				Action:      "impersonate",
				Permission:  verbResource(rule, "serviceaccounts"),
				Description: "can impersonate any ServiceAccount cluster-wide",
			})
		} else {
			for _, target := range impersonationTargets(rule, podCreateTargets(clusterScope, rule.Namespace, subjectsByNs)) {
				if target.Key() == subject.Key() {
					continue
				}
				ensureSubjectNode(graph, target)
				add(nodeID(target), &models.EscalationEdge{
					Technique:   "KUBE-PRIVESC-008",
					Action:      "impersonate_serviceaccount",
					Permission:  verbResource(rule, "serviceaccounts"),
					Description: fmt.Sprintf("can impersonate ServiceAccount %s/%s", target.Namespace, target.Name),
				})
			}
		}
	}

	// read_secrets reaches the kube_system_secrets sink only from an unrestricted
	// grant: the sink means "compromise the kube-system secret store", which a
	// resourceNames-scoped grant (a get on a fixed set of named secrets) cannot
	// achieve. list/watch are already dropped for a name-scoped rule by the matcher;
	// this guard additionally suppresses the surviving name-scoped `get` so a
	// least-privilege "get one specific secret" grant no longer produces a spurious
	// kube-system-secrets escalation path. (Inspecting whether a named secret is
	// itself sensitive is the resourceName-aware enhancement tracked in the research
	// doc; until then we prefer no false positive here.)
	if !rule.NameScoped() && matchesResourceVerb(rule, []string{"secrets"}, []string{"get", "list", "watch"}) {
		if clusterScope || rule.Namespace == "kube-system" {
			// Label the edge with the technique of the strongest verb held so the
			// correlation pass amplifies the matching rbac finding: list/watch
			// (enumerate everything) is KUBE-PRIVESC-005, a get-only grant is -006.
			technique := "KUBE-PRIVESC-006"
			if matchesResourceVerb(rule, []string{"secrets"}, []string{"list", "watch"}) {
				technique = "KUBE-PRIVESC-005"
			}
			add(sinkKubeSystemSecrets, &models.EscalationEdge{
				Technique:   technique,
				Action:      "read_secrets",
				Permission:  verbResource(rule, "secrets"),
				Description: "can read secrets in kube-system or cluster-wide",
			})
		}
	}

	if matchesResourceVerb(rule, []string{"nodes/proxy"}, []string{"get"}) {
		add(sinkNodeEscape, &models.EscalationEdge{
			Technique:   "KUBE-PRIVESC-012",
			Action:      "nodes_proxy",
			Permission:  "get nodes/proxy",
			Description: "can reach kubelet API via nodes/proxy WebSocket verb confusion",
		})
	}

	if matchesResourceVerb(rule, []string{"pods"}, []string{"create"}) {
		targets := podCreateTargets(clusterScope, rule.Namespace, subjectsByNs)
		for _, target := range targets {
			if target.Key() == subject.Key() {
				continue
			}
			ensureSubjectNode(graph, target)
			add(nodeID(target), &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-001",
				Action:      "pod_create_token_theft",
				Permission:  "create pods",
				Description: fmt.Sprintf("can create pods that mount ServiceAccount %s/%s", target.Namespace, target.Name),
				// A new pod that mounts the SA's token: the attacker holds that token and
				// controls the pod, but the pod carries none of the SA's existing pods'
				// privileged settings. Creating a pod that is itself privileged is
				// pod_create_privileged_escape, a separate edge gated on admission.
				Grants: models.FootholdIdentity | models.FootholdToken | models.FootholdNewPod,
			})
		}
	}

	if matchesResourceVerb(rule, []string{"pods/exec", "pods/attach"}, []string{"create", "get"}) {
		targets := execTargets(rule, clusterScope, podSAsByNs, podSAsByName)
		for _, target := range targets {
			if target.Key() == subject.Key() {
				continue
			}
			ensureSubjectNode(graph, target)
			add(nodeID(target), &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-004",
				Action:      "pod_exec",
				Permission:  verbResource(rule, "pods/exec|pods/attach"),
				Description: fmt.Sprintf("can exec into pods running as ServiceAccount %s/%s", target.Namespace, target.Name),
				Grants:      shellFoothold(target, tokenMounted),
			})
		}
	}

	if matchesResourceVerb(rule, []string{"pods/ephemeralcontainers"}, []string{"update", "patch"}) {
		targets := execTargets(rule, clusterScope, podSAsByNs, podSAsByName)
		for _, target := range targets {
			if target.Key() == subject.Key() {
				continue
			}
			ensureSubjectNode(graph, target)
			add(nodeID(target), &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-013",
				Action:      "ephemeral_container_inject",
				Permission:  verbResource(rule, "pods/ephemeralcontainers"),
				Description: fmt.Sprintf("can inject an ephemeral container into pods running as ServiceAccount %s/%s", target.Namespace, target.Name),
				Grants:      shellFoothold(target, tokenMounted),
			})
		}
	}

	// update/patch on the main `pods` resource. The API server's pod update
	// validation (ValidatePodUpdate in pkg/apis/core/validation) keeps the container
	// and initContainer image fields mutable on a live pod, and nothing in-tree
	// re-checks who changed them: the kubelet sees a new image on its next sync and
	// restarts that container with it, inside the same pod sandbox. The replacement
	// container keeps the pod's ServiceAccount token mount, securityContext, host
	// namespaces, and volumes, so this is the exec/ephemeral-container position
	// reached through a write verb the `edit` ClusterRole and many operator roles
	// carry for label and annotation patching. No workload controller reverts it:
	// ReplicaSet, StatefulSet, and DaemonSet compare pod labels and hashes, not
	// container images, so the swapped pod runs until something else deletes it.
	// resourceNames scope the grant to the named pods, exactly as for exec.
	if matchesResourceVerb(rule, []string{"pods"}, []string{"update", "patch"}) {
		targets := execTargets(rule, clusterScope, podSAsByNs, podSAsByName)
		for _, target := range targets {
			if target.Key() == subject.Key() {
				continue
			}
			ensureSubjectNode(graph, target)
			add(nodeID(target), &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-034",
				Action:      "pod_image_hijack",
				Permission:  verbResource(rule, "pods"),
				Description: fmt.Sprintf("can swap the container image of pods running as ServiceAccount %s/%s and run code inside them", target.Namespace, target.Name),
				Grants:      shellFoothold(target, tokenMounted),
			})
		}
	}

	if matchesResourceVerb(rule, []string{"serviceaccounts/token"}, []string{"create"}) {
		targets := podCreateTargets(clusterScope, rule.Namespace, subjectsByNs)
		for _, target := range targets {
			if target.Key() == subject.Key() {
				continue
			}
			ensureSubjectNode(graph, target)
			add(nodeID(target), &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-014",
				Action:      "token_request",
				Permission:  "create serviceaccounts/token",
				Description: fmt.Sprintf("can mint tokens for ServiceAccount %s/%s", target.Namespace, target.Name),
				// A minted token is a credential in hand: the holder can request it with
				// any audience, so it also reaches an external exchange such as IRSA.
				Grants: models.FootholdIdentity | models.FootholdToken,
			})
		}
	}

	if clusterScope && matchesResourceVerb(rule, []string{"serviceaccounts/token"}, []string{"create"}) {
		add(sinkTokenMint, &models.EscalationEdge{
			Technique:   "KUBE-PRIVESC-014",
			Action:      "mint_arbitrary_token",
			Permission:  "create serviceaccounts/token (cluster-wide)",
			Description: "can mint a service-account token for any ServiceAccount in any namespace",
		})
	}

	// CSR approval to system:masters needs both halves of a two-rule correlation, so
	// it cannot be decided one rule at a time. It lives in addCSRApprovalEdge,
	// alongside the other correlation builders.
}

// addNamespaceAdminTokenTheftEdges links each namespace-admin sink onward to every
// ServiceAccount living in that namespace. Namespace-admin over X means the holder
// can create a pod as any SA in X, exec into its pods, or read its token Secret, so
// every co-located identity is effectively theirs. This is what turns a bounded
// namespace grant into a cluster-wide path when X co-hosts a privileged controller.
//
// Iteration runs over a sorted key list so edge order stays deterministic across runs.
func addNamespaceAdminTokenTheftEdges(graph *models.EscalationGraph, subjectsByNs map[string][]models.SubjectRef) {
	sinkIDs := make([]string, 0, len(graph.Nodes))
	for id, node := range graph.Nodes {
		if node.IsSink && node.Target == models.TargetNamespaceAdmin {
			sinkIDs = append(sinkIDs, id)
		}
	}
	sort.Strings(sinkIDs)

	for _, sinkID := range sinkIDs {
		namespace := graph.Nodes[sinkID].TargetNamespace
		for _, target := range subjectsByNs[namespace] {
			ensureSubjectNode(graph, target)
			addEdge(graph, sinkID, nodeID(target), &models.EscalationEdge{
				Technique:   "KUBE-PRIVESC-010",
				Action:      "colocated_sa_token_theft",
				Permission:  "namespace-admin in " + namespace,
				Description: fmt.Sprintf("can steal the token of co-located ServiceAccount %s/%s", target.Namespace, target.Name),
				// Namespace-admin can create pods as the SA, exec into its pods, and
				// mint its tokens, so it holds every position the SA node stands for.
				Grants: footholdAll,
			})
		}
	}
}

// addRBACWriteEdges emits the KUBE-PRIVESC-010 (binding write) and KUBE-PRIVESC-009
// (bind/escalate) edges. Both are conjunctions of two verbs, and neither half
// escalates on its own.
//
// Kubernetes runs an escalation-prevention check on every (Cluster)RoleBinding
// create AND update: the writer must already hold every permission the referenced
// role grants, or hold `bind` on that role, or the write is refused with a Forbidden
// naming the missing rules. `create clusterrolebindings` by itself therefore
// predicts a route the API server denies. The mirror is equally true: `bind` with no
// way to write a binding grants nothing.
//
// `escalate` pairs with role writes rather than binding writes. It lifts the same
// "you may only grant what you already hold" rule for Role and ClusterRole content,
// so a subject that can update a role AND holds `escalate` can widen a role it is
// already bound to. It must be bound to something or it would not hold these grants
// in the first place, which is why this arm needs no binding write.
//
// A subject holding only a binding write is not harmless, it is just not escalating:
// the check passes for permissions it already holds, so it can hand its own
// privileges to other subjects. That is lateral spread and persistence, and the rbac
// module still reports it as a flat KUBE-PRIVESC-010 finding. Only the graph's claim
// of a path to a higher sink is gated here.
//
// `bind` is authorized per role name: BindingAuthorized
// (kubernetes/kubernetes pkg/registry/rbac/escalation_check.go) checks `bind` on
// `clusterroles` (or `roles`) with the binding's roleRef.name as the object name. A
// `bind` grant scoped with resourceNames therefore carries exactly the roles it names,
// and the two arms below each count it only when it can name a role that reaches
// their sink (bindReaches). A scoped `bind` that qualifies for neither arm produces no
// edge at all; the flat KUBE-PRIVESC-009 finding still reports it, tagged
// scope:resource-names. clusterRoles is the snapshot's ClusterRoles, needed to
// recognise a custom role with the triple wildcard as admin-equivalent.
func addRBACWriteEdges(graph *models.EscalationGraph, subject models.SubjectRef, rules []permissions.EffectiveRule, clusterRoles []rbacv1.ClusterRole) {
	// A ClusterRoleBinding to cluster-admin, or to a custom ClusterRole with the
	// triple wildcard, is the cluster_admin route.
	adminEquivalent := func(name string) bool {
		return permissions.IsAdminEquivalentClusterRole(name, clusterRoles)
	}
	// A RoleBinding to any of these gives full control of the namespace it lives in.
	// `admin` is the built-in namespace-admin ClusterRole; the cluster-admin
	// equivalents grant at least as much when bound into one namespace.
	namespaceAdminEquivalent := func(name string) bool {
		return name == "admin" || adminEquivalent(name)
	}

	// Cluster-scoped halves. clusterrolebindings and clusterroles are cluster-scoped
	// resources, so a RoleBinding granting a verb on them is dead RBAC and only this
	// arm consults them. bind and bindNs are the same verb qualified for the two sinks:
	// bind feeds the cluster_admin arm, bindNs the namespace_admin arm.
	bindingWrite, bind, bindNs := map[cutKey]bool{}, map[cutKey]bool{}, map[cutKey]bool{}
	roleWrite, escalate := map[cutKey]bool{}, map[cutKey]bool{}
	// Namespace-scoped halves, keyed by the binding's namespace.
	bindingWriteNs := map[string]map[cutKey]bool{}
	roleWriteNs, escalateNs := map[string]map[cutKey]bool{}, map[string]map[cutKey]bool{}

	mark := func(byNamespace map[string]map[cutKey]bool, namespace string, key cutKey) {
		if byNamespace[namespace] == nil {
			byNamespace[namespace] = map[cutKey]bool{}
		}
		byNamespace[namespace][key] = true
	}

	writeVerbs := []string{"create", "update", "patch"}
	for _, rule := range rules {
		key := cutKey{binding: rule.SourceBinding, namespace: rule.Namespace}
		if rule.Namespace == "" {
			if matchesResourceVerb(rule, []string{"rolebindings", "clusterrolebindings"}, writeVerbs) {
				bindingWrite[key] = true
			}
			if bindReaches(rule, adminEquivalent) {
				bind[key] = true
			}
			if bindReaches(rule, namespaceAdminEquivalent) {
				bindNs[key] = true
			}
			if matchesResourceVerb(rule, []string{"roles", "clusterroles"}, writeVerbs) {
				roleWrite[key] = true
			}
			if matchesResourceVerb(rule, []string{"roles", "clusterroles"}, []string{"escalate"}) {
				escalate[key] = true
			}
			continue
		}
		if matchesResourceVerb(rule, []string{"rolebindings"}, writeVerbs) {
			mark(bindingWriteNs, rule.Namespace, key)
		}
		if matchesResourceVerb(rule, []string{"roles"}, writeVerbs) {
			mark(roleWriteNs, rule.Namespace, key)
		}
		if matchesResourceVerb(rule, []string{"roles"}, []string{"escalate"}) {
			mark(escalateNs, rule.Namespace, key)
		}
	}

	if len(bindingWrite) > 0 && len(bind) > 0 {
		ensureSubjectNode(graph, subject)
		addEdge(graph, nodeID(subject), sinkClusterAdmin, &models.EscalationEdge{
			Technique:   "KUBE-PRIVESC-010",
			Action:      "modify_role_binding",
			Permission:  "create/update (cluster)rolebindings + bind (cluster)roles",
			Description: "can bind itself to any role, holding the `bind` verb that satisfies RBAC escalation prevention",
			CutBreakers: cutBreakers(bindingWrite, bind),
		})
	}

	if len(roleWrite) > 0 && len(escalate) > 0 {
		ensureSubjectNode(graph, subject)
		addEdge(graph, nodeID(subject), sinkClusterAdmin, &models.EscalationEdge{
			Technique:   "KUBE-PRIVESC-009",
			Action:      "bind_or_escalate",
			Permission:  "create/update (cluster)roles + escalate",
			Description: "can widen a role it is already bound to, holding the `escalate` verb that lifts RBAC escalation prevention",
			CutBreakers: cutBreakers(roleWrite, escalate),
		})
	}

	// A RoleBinding can bind a ClusterRole into its own namespace, and that is the
	// route to namespace-admin. It needs `bind` on clusterroles, and clusterroles is
	// cluster-scoped, so the bind half of this arm is only ever the cluster-scoped
	// one. Namespaces are walked in sorted order because BFS breaks ties on edge
	// insertion order and map iteration is not deterministic.
	if len(bindNs) > 0 {
		for _, namespace := range slices.Sorted(maps.Keys(bindingWriteNs)) {
			ensureSubjectNode(graph, subject)
			addEdge(graph, nodeID(subject), ensureNamespaceAdminSink(graph, namespace), &models.EscalationEdge{
				Technique:        "KUBE-PRIVESC-010",
				Action:           "modify_role_binding",
				Permission:       "create/update rolebindings + bind (cluster)roles",
				Description:      fmt.Sprintf("can RoleBind itself to any ClusterRole within namespace %s, holding the `bind` verb that satisfies RBAC escalation prevention", namespace),
				BindingNamespace: namespace,
				CutBreakers:      cutBreakers(bindingWriteNs[namespace], bindNs),
			})
		}
	}

	for _, namespace := range slices.Sorted(maps.Keys(roleWriteNs)) {
		if len(escalateNs[namespace]) == 0 {
			continue
		}
		ensureSubjectNode(graph, subject)
		addEdge(graph, nodeID(subject), ensureNamespaceAdminSink(graph, namespace), &models.EscalationEdge{
			Technique:        "KUBE-PRIVESC-009",
			Action:           "bind_or_escalate",
			Permission:       "create/update roles + escalate",
			Description:      fmt.Sprintf("can widen a Role it is already bound to within namespace %s, holding the `escalate` verb that lifts RBAC escalation prevention", namespace),
			BindingNamespace: namespace,
			CutBreakers:      cutBreakers(roleWriteNs[namespace], escalateNs[namespace]),
		})
	}
}

// bindReaches reports whether a cluster-scoped rule grants `bind` that can name a role
// admits accepts. An unscoped grant can name any role, so it qualifies whenever it
// grants `bind` on roles or clusterroles, as it always has. A name-scoped grant
// qualifies only if one of its resourceNames is a ClusterRole admits accepts, and only
// if the grant covers `clusterroles`: BindingAuthorized checks a ClusterRole roleRef
// against the `clusterroles` resource, so a name on a `roles`-only grant names a Role
// and can never bind cluster-admin. Names are compared exactly (ResourceNameMatches).
func bindReaches(rule permissions.EffectiveRule, admits func(string) bool) bool {
	if !rule.NameScoped() {
		return matchesResourceVerb(rule, []string{"roles", "clusterroles"}, []string{"bind"})
	}
	if !matchesResourceVerb(rule, []string{"clusterroles"}, []string{"bind"}) {
		return false
	}
	return slices.ContainsFunc(rule.ResourceNames, admits)
}

// boundUsers lists the distinct User subjects some binding in the snapshot names.
// Those are the only users worth impersonating: a username no binding mentions
// carries no permissions at all, so an edge to it would assert reach the cluster
// does not grant. system: users are left out because the graph already refuses to
// launder a path through a control-plane identity (they are valid only as terminal
// sinks reached by an explicit edge), so an edge to one could never be traversed.
func boundUsers(snapshot models.Snapshot) []models.SubjectRef {
	seen := map[string]bool{}
	var users []models.SubjectRef
	collect := func(subjects []rbacv1.Subject) {
		for _, subject := range subjects {
			if subject.Kind != "User" || subject.Name == "" || strings.HasPrefix(subject.Name, "system:") || seen[subject.Name] {
				continue
			}
			seen[subject.Name] = true
			users = append(users, models.SubjectRef{Kind: "User", Name: subject.Name})
		}
	}
	for _, binding := range snapshot.Resources.RoleBindings {
		collect(binding.Subjects)
	}
	for _, binding := range snapshot.Resources.ClusterRoleBindings {
		collect(binding.Subjects)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })
	return users
}

// boundGroups lists the distinct Group subjects some binding in the snapshot names:
// the groups a name-scoped `impersonate groups` grant can usefully reach. A group no
// binding mentions carries no RBAC permissions, so an edge to it would assert reach
// the cluster does not grant (its members may still matter to a webhook authorizer,
// which the snapshot cannot see).
//
// system: groups are left out for the reason boundUsers leaves out system: users: the
// graph never traverses a control-plane identity, so an edge to one could never be
// walked. system:masters in particular is not listed here, because the caller routes
// it to the system_masters and cluster_admin sinks directly. The implicit groups
// (system:authenticated, system:serviceaccounts[:<ns>]) are the exception: they are
// ordinary traversable nodes (see isImplicitGroup), and impersonating
// system:serviceaccounts:<ns> does hand a User that namespace's group grants.
func boundGroups(snapshot models.Snapshot) []models.SubjectRef {
	seen := map[string]bool{}
	var groups []models.SubjectRef
	collect := func(subjects []rbacv1.Subject) {
		for _, subject := range subjects {
			if subject.Kind != "Group" || subject.Name == "" || seen[subject.Name] {
				continue
			}
			ref := models.SubjectRef{Kind: "Group", Name: subject.Name}
			if strings.HasPrefix(subject.Name, "system:") && !isImplicitGroup(ref) {
				continue
			}
			seen[subject.Name] = true
			groups = append(groups, ref)
		}
	}
	for _, binding := range snapshot.Resources.RoleBindings {
		collect(binding.Subjects)
	}
	for _, binding := range snapshot.Resources.ClusterRoleBindings {
		collect(binding.Subjects)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	return groups
}

// impersonationTargets narrows impersonable candidates to the ones a rule reaches.
// `impersonate` acts on a named object, so a resourceNames-scoped rule authorizes it
// only for the names it lists (permissions.Grants keeps the verb matched for exactly
// that reason); an unscoped rule reaches every candidate.
//
// The apiserver authorizes each impersonated name separately: Impersonate-User: alice
// is checked as `impersonate users` with name alice, Impersonate-Group: X as
// `impersonate groups` with name X, and an Impersonate-User of
// `system:serviceaccount:ns:name` as `impersonate serviceaccounts` with name `name` in
// namespace ns (WithImpersonation in k8s.io/apiserver/pkg/endpoints/filters/impersonation).
// So candidates match on their Name alone.
//
// The comparison is an exact string match, as in ResourceNameMatches
// (kubernetes/kubernetes pkg/apis/rbac/v1/evaluation_helpers.go). A resourceNames
// entry of "*" is a literal name and reaches only an identity literally named "*". Do
// not special-case it. The `signers` resource is the one place "*" is a wildcard,
// because it has its own signer-name grammar (permissions.SignersCovered); that
// grammar does not apply to impersonation.
func impersonationTargets(rule permissions.EffectiveRule, candidates []models.SubjectRef) []models.SubjectRef {
	if !rule.NameScoped() {
		return candidates
	}
	var targets []models.SubjectRef
	for _, candidate := range candidates {
		if slices.Contains(rule.ResourceNames, candidate.Name) {
			targets = append(targets, candidate)
		}
	}
	return targets
}

// addSecretMintEdge emits the KUBE-PRIVESC-007 edge: a subject that holds BOTH
// cluster-scoped `create secrets` and `get secrets` can create a legacy
// ServiceAccount-token Secret and read the controller-populated token, minting
// a token for any ServiceAccount. We model only the cluster-scoped (mint-any)
// case in the graph (-> sinkTokenMint); narrower namespaced create+get still
// surfaces as the standalone KUBE-PRIVESC-007 rbac finding.
//
// This edge deliberately carries no SourceBinding: the two halves (create, get) can
// come from two different bindings, so no single binding name would be correct as
// "the" grantor of the whole edge. That is a different question from what a cut
// would BREAK, though: whenever a half has exactly one grantor, cutting that one
// binding un-grants the half, and the correlation no longer holds no matter what
// the other half still has. CutBreakers records that binding for each half with a
// sole grantor, so the cut-resilient pass can correctly ban this edge when the cut
// removes a capability it depends on. A half held by two or more bindings
// contributes nothing, because cutting one of them leaves the others granting it
// and the half survives.
func addSecretMintEdge(graph *models.EscalationGraph, subject models.SubjectRef, rules []permissions.EffectiveRule) {
	createBy, getBy := map[cutKey]bool{}, map[cutKey]bool{}
	for _, r := range rules {
		if r.Namespace != "" {
			continue
		}
		key := cutKey{binding: r.SourceBinding, namespace: r.Namespace}
		if matchesResourceVerb(r, []string{"secrets"}, []string{"create"}) {
			createBy[key] = true
		}
		if matchesResourceVerb(r, []string{"secrets"}, []string{"get"}) {
			getBy[key] = true
		}
	}
	if len(createBy) == 0 || len(getBy) == 0 {
		return
	}
	ensureSubjectNode(graph, subject)
	addEdge(graph, nodeID(subject), sinkTokenMint, &models.EscalationEdge{
		Technique:   "KUBE-PRIVESC-007",
		Action:      "secret_mint_token",
		Permission:  "create + get secrets (cluster-wide)",
		Description: "can create a legacy ServiceAccount-token Secret and read the minted token for any ServiceAccount",
		CutBreakers: cutBreakers(createBy, getBy),
	})
}

// addNodeMigrateEdge emits the KUBE-PRIVESC-016 edge: a subject that can remove
// pods AND manipulate node scheduling cluster-wide can evict sensitive pods and steer
// their reschedule onto an attacker-controlled node, then steal their tokens.
//
// Each half has several grants that do the job (nodeMigratePodRemoval and
// nodeMigrateNodeControl list them). Removing a pod is `delete pods`, `deletecollection
// pods` (every pod in scope at once), or `create pods/eviction` (the Eviction API,
// which deletes the pod once its PodDisruptionBudget allows). Node control is
// `update`/`patch` on `nodes/status`, `update`/`patch` on `nodes` (`kubectl cordon`
// patches spec.unschedulable and `kubectl taint` patches spec.taints, both on the
// main resource), or `delete nodes`. The pod half counts namespaced grants because
// pods are namespaced; the node half counts only cluster-scoped grants because nodes
// are not.
//
// This edge deliberately carries no SourceBinding: the two halves (pod removal,
// node manipulation) can come from two different bindings, so no single binding
// name would be correct as "the" grantor of the whole edge. That is a different
// question from what a cut would BREAK, though: whenever a half has exactly one
// grantor, cutting that one binding un-grants the half, and the correlation no
// longer holds no matter what the other half still has. CutBreakers records that
// binding for each half with a sole grantor, so the cut-resilient pass can
// correctly ban this edge when the cut removes a capability it depends on. A half
// held by two or more bindings contributes nothing, because cutting one of them
// leaves the others granting it and the half survives.
//
// Permission names the grant that matched each half, taken from the first rule (in
// the subject's rule order) that grants it, so the reader sees the verb they need to
// revoke rather than a generic label.
func addNodeMigrateEdge(graph *models.EscalationGraph, subject models.SubjectRef, rules []permissions.EffectiveRule) {
	deleteBy, manipBy := map[cutKey]bool{}, map[cutKey]bool{}
	var podAction, nodeAction string
	for _, r := range rules {
		if action := firstGrant(r, nodeMigratePodRemoval); action != "" {
			deleteBy[cutKey{binding: r.SourceBinding, namespace: r.Namespace}] = true
			if podAction == "" {
				podAction = action
			}
		}
		if r.Namespace != "" {
			continue
		}
		if action := firstGrant(r, nodeMigrateNodeControl); action != "" {
			manipBy[cutKey{binding: r.SourceBinding, namespace: r.Namespace}] = true
			if nodeAction == "" {
				nodeAction = action
			}
		}
	}
	if len(deleteBy) == 0 || len(manipBy) == 0 {
		return
	}
	ensureSubjectNode(graph, subject)
	addEdge(graph, nodeID(subject), sinkNodeEscape, &models.EscalationEdge{
		Technique:   "KUBE-PRIVESC-016",
		Action:      "node_drain_migrate",
		Permission:  podAction + " + " + nodeAction,
		Description: "can migrate sensitive pods onto an attacker-controlled node via eviction + node manipulation",
		CutBreakers: cutBreakers(deleteBy, manipBy),
	})
}

// verbOn is one (verb, resource) grant an edge builder looks for. The resource's API
// group comes from resourceAPIGroup, as everywhere else in this file.
type verbOn struct {
	verb     string
	resource string
}

// nodeMigratePodRemoval and nodeMigrateNodeControl are the two halves of
// KUBE-PRIVESC-016, in the order firstGrant tries them. Most direct first, so a rule
// granting several (the built-in `edit` role grants delete, deletecollection, and
// pods/eviction create) is labelled by the plainest one. The rbac analyzer keeps the
// same lists (podRemovalAction / nodeControlAction); change both together.
var (
	nodeMigratePodRemoval = []verbOn{
		{"delete", "pods"},
		{"deletecollection", "pods"},
		{"create", "pods/eviction"},
	}
	nodeMigrateNodeControl = []verbOn{
		{"update", "nodes/status"},
		{"patch", "nodes/status"},
		{"update", "nodes"},
		{"patch", "nodes"},
		{"delete", "nodes"},
	}
)

// firstGrant returns "verb resource" for the first grant in grants that rule
// authorizes, or "" when it authorizes none. It honors resourceNames through
// matchesResourceVerb, so a name-scoped rule never matches `deletecollection` (a
// collection verb carries no object name to scope).
func firstGrant(rule permissions.EffectiveRule, grants []verbOn) string {
	for _, g := range grants {
		if matchesResourceVerb(rule, []string{g.resource}, []string{g.verb}) {
			return g.verb + " " + g.resource
		}
	}
	return ""
}

// addCSRApprovalEdge emits the KUBE-PRIVESC-011 edge: a subject that holds BOTH
// cluster-scoped `create certificatesigningrequests` and cluster-scoped `update` or
// `patch` on `certificatesigningrequests/approval` can submit a CSR whose Subject
// carries `O=system:masters` (or any principal it chooses), approve its own request,
// and authenticate to the apiserver as cluster-admin. CSRs are cluster-scoped, so a
// namespaced grant of either verb is dead RBAC and is skipped for both halves. Unlike
// addNodeMigrateEdge, which counts namespaced grants for its `delete pods` half
// because pods are namespaced, neither CSR half has a namespaced form worth counting.
//
// This edge deliberately carries no SourceBinding: the two halves (create, approve)
// can come from two different bindings, so no single binding name would be correct as
// "the" grantor of the whole edge. That is a different question from what a cut would
// BREAK, though: whenever a half has exactly one grantor, cutting that one binding
// un-grants the half, and the correlation no longer holds no matter what the other
// half still has. CutBreakers records that binding for each half with a sole grantor,
// so the cut-resilient pass can correctly ban this edge when the cut removes a
// capability it depends on. A half held by two or more bindings contributes nothing,
// because cutting one of them leaves the others granting it and the half survives.
//
// Emission and provenance answer two different questions here, which is why this
// builder tracks them separately rather than mirroring its siblings exactly:
//
//   - "Does this half exist?" gates emission, and a full `*/*/*` rule does NOT count.
//     Such a subject is already reported as cluster-admin in one hop through that same
//     binding (KUBE-PRIVESC-017), and a second route to system:masters for it would be
//     noise. This mirrors the wildcard early return in addEdgesForRule, which the CSR
//     halves used to sit behind, so emission is exactly what it was before.
//   - "Who grants this half?" feeds cutBreakers, and a `*/*/*` rule DOES count, because
//     it really does grant the verb. A half granted by both a wildcard binding and a
//     narrow one therefore has no sole grantor and contributes no breaker: cutting the
//     narrow binding leaves the wildcard one still granting it, so the route survives.
//
// Grantor collection goes through matchesResourceVerb, which honors resourceNames. A
// `*/*/*` rule pinned to resourceNames grants the approve half (update/patch name an
// object) but not the create half (create on a top-level resource carries no name at
// authorization time), so it is recorded as a grantor of one half only. That is
// deliberate: do not "tidy" it into an unconditional grant of both halves.
func addCSRApprovalEdge(graph *models.EscalationGraph, subject models.SubjectRef, rules []permissions.EffectiveRule) {
	createBy, approveBy := map[cutKey]bool{}, map[cutKey]bool{}
	// Narrow means "granted by something other than a full `*/*/*` rule". Emission
	// requires both halves to be held narrowly; the maps above stay wildcard-inclusive.
	var createNarrow, approveNarrow bool
	for _, r := range rules {
		if r.Namespace != "" {
			continue
		}
		key := cutKey{binding: r.SourceBinding, namespace: r.Namespace}
		if matchesResourceVerb(r, []string{"certificatesigningrequests"}, []string{"create"}) {
			createBy[key] = true
			createNarrow = createNarrow || !isFullWildcardRule(r)
		}
		if matchesResourceVerb(r, []string{"certificatesigningrequests/approval"}, []string{"update", "patch"}) {
			approveBy[key] = true
			approveNarrow = approveNarrow || !isFullWildcardRule(r)
		}
	}
	if !createNarrow || !approveNarrow {
		return
	}
	ensureSubjectNode(graph, subject)
	addEdge(graph, nodeID(subject), sinkSystemMasters, &models.EscalationEdge{
		Technique:   "KUBE-PRIVESC-011",
		Action:      "csr_approve",
		Permission:  "create certificatesigningrequests + update certificatesigningrequests/approval",
		Description: "can submit a CSR claiming a privileged identity (a kube-system ServiceAccount CN, or system:masters where CertificateSubjectRestriction is off) and self-approve it, minting a CA-signed client cert",
		CutBreakers: cutBreakers(createBy, approveBy),
	})
}

// addCSRSignEdge emits the KUBE-PRIVESC-024 edge: a subject that holds BOTH `sign` on
// the `signers` resource covering `kubernetes.io/kube-apiserver-client` and cluster-scoped
// `update`/`patch` on `certificatesigningrequests/status` does not need the approval path
// at all. It is the signer: it writes the issued certificate onto the CSR status itself,
// which is the write the CertificateSigning admission plugin authorizes via that `sign` verb.
//
// Only the kube-apiserver-client signer produces an edge, even though the rbac analyzer's
// -024 finding also fires for the kubelet signers and legacy-unknown. The reason is what
// the sink means: kube-apiserver-client accepts an arbitrary Subject DN, so control of it
// reaches any identity in the cluster and system:masters is a fair terminal. The kubelet
// signers only mint node identities, and the graph has no node-identity sink to point at;
// pointing them at system_masters would overstate the gain. The finding still reports them.
//
// The edge is rated `hard` rather than `easy` (see actionDifficulty). Holding the grant is
// not the whole exploit here: the certificate written back must chain to a CA in the
// apiserver's `--client-ca-file`, which the designated signer holds by definition but which
// the snapshot cannot confirm. That is exactly what the difficulty axis exists to express,
// so the chain attenuates instead of the edge silently claiming a key it cannot see.
//
// Provenance follows addCSRApprovalEdge exactly: a full `*/*/*` rule does not count toward
// emission (such a subject is already cluster-admin through KUBE-PRIVESC-017) but does count
// as a grantor for CutBreakers, so a half held by both a wildcard and a narrow binding has
// no sole grantor and contributes no breaker.
func addCSRSignEdge(graph *models.EscalationGraph, subject models.SubjectRef, rules []permissions.EffectiveRule) {
	signBy, statusBy := map[cutKey]bool{}, map[cutKey]bool{}
	var signNarrow, statusNarrow bool
	for _, r := range rules {
		if r.Namespace != "" {
			continue // signers and CSRs are cluster-scoped; namespaced grants are dead RBAC
		}
		key := cutKey{binding: r.SourceBinding, namespace: r.Namespace}
		if len(r.SignersCovered([]string{permissions.SignerAPIServerClient}, "sign")) > 0 {
			signBy[key] = true
			signNarrow = signNarrow || !isFullWildcardRule(r)
		}
		if matchesResourceVerb(r, []string{"certificatesigningrequests/status"}, []string{"update", "patch"}) {
			statusBy[key] = true
			statusNarrow = statusNarrow || !isFullWildcardRule(r)
		}
	}
	if !signNarrow || !statusNarrow {
		return
	}
	ensureSubjectNode(graph, subject)
	addEdge(graph, nodeID(subject), sinkSystemMasters, &models.EscalationEdge{
		Technique:   "KUBE-PRIVESC-024",
		Action:      "csr_sign",
		Permission:  "sign signers/kubernetes.io/kube-apiserver-client + update certificatesigningrequests/status",
		Description: "is an authorized signer for apiserver client certificates and can issue one for any identity without an approval step",
		CutBreakers: cutBreakers(signBy, statusBy),
	})
}

// cutBreakers computes, for each half of a two-rule correlation edge, the binding
// that would break it if the subject were cut from it: the half's SOLE grantor. A
// half granted by zero or several distinct bindings contributes nothing, because
// cutting one of several still leaves the others granting it and the correlation
// still holds. Shared by addSecretMintEdge, addNodeMigrateEdge and addCSRApprovalEdge,
// the three builders that correlate two RBAC rules rather than deriving from a single one.
func cutBreakers(halves ...map[cutKey]bool) []models.BindingRef {
	var breakers []models.BindingRef
	seen := map[cutKey]bool{}
	for _, half := range halves {
		if len(half) != 1 {
			continue
		}
		for key := range half {
			if key.binding == "" || seen[key] {
				continue
			}
			seen[key] = true
			breakers = append(breakers, models.BindingRef{Name: key.binding, Namespace: key.namespace})
		}
	}
	return breakers
}

// addPrivilegedPodCreateEdges emits the KUBE-PRIVESC-002 edge: a subject that
// can `create pods` in a namespace whose Pod Security Admission posture does
// not block privileged pods can launch a privileged pod and escape to the node.
// Full wildcards are already cluster-admin (-017), so they are skipped.
// addMutatingPolicyEdge emits the KUBE-PRIVESC-019 edge: a subject that can write
// BOTH mutatingadmissionpolicies AND mutatingadmissionpolicybindings can author a
// CEL/JSONPatch mutation and bind it, injecting `privileged`/`hostPath`/a sidecar
// into pods at admission time cluster-wide, which is a node escape.
//
// Both resources are cluster-scoped, so only cluster-scoped rules count (a
// RoleBinding granting them is dead RBAC the authorizer never honors). Both halves
// are required: an unbound policy never executes, and a binding for no
// attacker-controlled policy mutates nothing, the same shape as KUBE-PRIVESC-010.
//
// The edge is gated on at least one namespace that Pod Security Admission does not
// restrict, because mutating admission runs before validating admission: an injected
// `privileged` pod is still rejected by PSA in a baseline/restricted namespace, so
// the mutation needs somewhere permissive to land. It targets node_escape, which the
// graph then continues into control-plane PKI theft when a schedulable control-plane
// node exists.
func addMutatingPolicyEdge(graph *models.EscalationGraph, subject models.SubjectRef, rules []permissions.EffectiveRule, privilegedNamespaces map[string]bool) {
	if len(privilegedNamespaces) == 0 {
		return
	}
	policyWrite, bindingWrite := map[cutKey]bool{}, map[cutKey]bool{}
	writeVerbs := []string{"create", "update", "patch"}
	for _, rule := range rules {
		if rule.Namespace != "" {
			continue
		}
		key := cutKey{binding: rule.SourceBinding, namespace: rule.Namespace}
		if matchesResourceVerb(rule, []string{"mutatingadmissionpolicies"}, writeVerbs) {
			policyWrite[key] = true
		}
		if matchesResourceVerb(rule, []string{"mutatingadmissionpolicybindings"}, writeVerbs) {
			bindingWrite[key] = true
		}
	}
	if len(policyWrite) == 0 || len(bindingWrite) == 0 {
		return
	}
	ensureSubjectNode(graph, subject)
	addEdge(graph, nodeID(subject), sinkNodeEscape, &models.EscalationEdge{
		Technique:   "KUBE-PRIVESC-019",
		Action:      "mutating_policy_inject",
		Permission:  "create/update mutatingadmissionpolicies + mutatingadmissionpolicybindings",
		Description: "can author and bind a MutatingAdmissionPolicy that injects a privileged/hostPath pod at admission time",
		CutBreakers: cutBreakers(policyWrite, bindingWrite),
	})
}

func addPrivilegedPodCreateEdges(graph *models.EscalationGraph, subject models.SubjectRef, rules []permissions.EffectiveRule, privilegedNamespaces map[string]bool) {
	// One edge per distinct granting binding, not one per subject. The cut-resilient pass
	// models removing this subject from a single binding, so two bindings granting the
	// same capability have to appear as two edges: collapsed into one, cutting it reports
	// the route closed while the other binding still opens it. Keyed on cutKey so the
	// builder and the cut agree on binding identity by construction.
	emitted := map[cutKey]bool{}
	for _, r := range rules {
		if !matchesResourceVerb(r, []string{"pods"}, []string{"create"}) {
			continue
		}
		if isFullWildcardRule(r) {
			continue
		}
		if !podCreateAllowsPrivileged(r.Namespace == "", r.Namespace, privilegedNamespaces) {
			continue
		}
		key := cutKey{binding: r.SourceBinding, namespace: r.Namespace}
		if emitted[key] {
			continue
		}
		emitted[key] = true
		ensureSubjectNode(graph, subject)
		addEdge(graph, nodeID(subject), sinkNodeEscape, &models.EscalationEdge{
			Technique:        "KUBE-PRIVESC-002",
			Action:           "pod_create_privileged_escape",
			Permission:       "create pods (Pod Security Admission does not block privileged)",
			Description:      "can create a privileged pod that escapes to the node",
			SourceBinding:    r.SourceBinding,
			SourceRole:       r.SourceRole,
			BindingNamespace: r.Namespace,
		})
	}
}

// podCreateAllowsPrivileged reports whether a pod-create grant can land a
// privileged pod: a cluster-scoped grant succeeds if any namespace allows
// privileged; a namespaced grant only if its own namespace does.
func podCreateAllowsPrivileged(clusterScope bool, namespace string, privilegedNamespaces map[string]bool) bool {
	if clusterScope {
		return len(privilegedNamespaces) > 0
	}
	return privilegedNamespaces[namespace]
}

// namespacesAllowingPrivileged mirrors the rbac analyzer helper of the same
// name: non-system namespaces whose Pod Security Admission `enforce` label is
// absent or "privileged" (baseline/restricted block privileged). Duplicated
// here rather than shared because privesc and rbac do not import each other.
func namespacesAllowingPrivileged(snapshot models.Snapshot) map[string]bool {
	out := map[string]bool{}
	for _, ns := range snapshot.Resources.Namespaces {
		switch ns.Name {
		case "kube-system", "kube-public", "kube-node-lease":
			continue
		}
		switch ns.Labels["pod-security.kubernetes.io/enforce"] {
		case "", "privileged":
			out[ns.Name] = true
		}
	}
	return out
}

// addPodEscapeEdges links a pod's ServiceAccount to the node-escape sink when the pod has host-escape-enabling settings.
//
// The edge needs FootholdPod: the escape uses this pod's own spec, so only code
// already running inside it can walk the edge. Holding the ServiceAccount's token
// (token_request, impersonation) or a new pod created as it is not enough.
func addPodEscapeEdges(graph *models.EscalationGraph, pod corev1.Pod) {
	reasons := podEscapeReasons(pod)
	if len(reasons) == 0 {
		return
	}
	ref := podServiceAccount(pod)
	ensureSubjectNode(graph, ref)
	addEdge(graph, nodeID(ref), sinkNodeEscape, &models.EscalationEdge{
		Technique:   "KUBE-ESCAPE",
		Action:      "pod_host_escape",
		Permission:  strings.Join(reasons, ","),
		Description: fmt.Sprintf("runs in pod %s/%s with %s", pod.Namespace, pod.Name, strings.Join(reasons, ", ")),
		Needs:       models.FootholdPod,
	})
}

// podServiceAccount returns the ServiceAccount a pod runs as, applying the API
// server's "default" fallback for an empty serviceAccountName.
func podServiceAccount(pod corev1.Pod) models.SubjectRef {
	name := pod.Spec.ServiceAccountName
	if name == "" {
		name = "default"
	}
	return models.SubjectRef{Kind: "ServiceAccount", Name: name, Namespace: pod.Namespace}
}

// serviceAccountsWithAPIToken reports, per ServiceAccount key, whether at least one
// pod running as that ServiceAccount carries an API token for it. A shell in such a
// pod yields the ServiceAccount's identity. A shell in a pod without one yields the
// pod and nothing more.
func serviceAccountsWithAPIToken(snapshot models.Snapshot) map[string]bool {
	saAutomount := serviceAccountAutomount(snapshot)
	result := map[string]bool{}
	for _, pod := range snapshot.Resources.Pods {
		ref := podServiceAccount(pod)
		if podMountsAPIToken(pod, saAutomount[ref.Key()]) {
			result[ref.Key()] = true
		}
	}
	return result
}

// podMountsAPIToken applies the ServiceAccount admission plugin's automount rule:
// the pod's automountServiceAccountToken wins when set, then the ServiceAccount's,
// and the default is true. A ServiceAccount missing from the snapshot keeps the
// default. A pod that opts out can still project a token volume itself; one with no
// audience is valid against the API server, so it counts too. A token with an
// audience (IRSA's sts.amazonaws.com, a Vault role) is not an API credential.
func podMountsAPIToken(pod corev1.Pod, saAutomount *bool) bool {
	for _, volume := range pod.Spec.Volumes {
		if volume.Projected == nil {
			continue
		}
		for _, source := range volume.Projected.Sources {
			if source.ServiceAccountToken != nil && source.ServiceAccountToken.Audience == "" {
				return true
			}
		}
	}
	if pod.Spec.AutomountServiceAccountToken != nil {
		return *pod.Spec.AutomountServiceAccountToken
	}
	if saAutomount != nil {
		return *saAutomount
	}
	return true
}

// shellFoothold is what a shell in the pods running as target yields (exec, attach,
// or an ephemeral container): always the pods, and, when one of them mounts the API
// token, that token in hand (which also lets the holder act as the identity).
func shellFoothold(target models.SubjectRef, tokenMounted map[string]bool) models.Foothold {
	if tokenMounted[target.Key()] {
		return models.FootholdPod | models.FootholdToken | models.FootholdIdentity
	}
	return models.FootholdPod
}

// podEscapeReasons lists the reasons a pod could be used to escape to the node (host namespaces, privileged, sensitive hostPath).
func podEscapeReasons(pod corev1.Pod) []string {
	var reasons []string
	if pod.Spec.HostPID {
		reasons = append(reasons, "hostPID")
	}
	if pod.Spec.HostNetwork {
		reasons = append(reasons, "hostNetwork")
	}
	if pod.Spec.HostIPC {
		reasons = append(reasons, "hostIPC")
	}
	for _, container := range append(append([]corev1.Container{}, pod.Spec.InitContainers...), pod.Spec.Containers...) {
		if container.SecurityContext != nil && container.SecurityContext.Privileged != nil && *container.SecurityContext.Privileged {
			reasons = append(reasons, "privileged")
			break
		}
	}
	for _, volume := range pod.Spec.Volumes {
		if volume.HostPath == nil {
			continue
		}
		if isSensitiveHostPath(volume.HostPath.Path) {
			reasons = append(reasons, "hostPath:"+volume.HostPath.Path)
		}
	}
	return reasons
}

// isSensitiveHostPath reports whether a hostPath value is one of the well-known escape-enabling mounts.
// It compares canonical paths (see hostpath.Canonical), so "/var/run//docker.sock",
// "/run/docker.sock" and "/etc/" match like their usual spellings.
func isSensitiveHostPath(path string) bool {
	sensitive := []string{
		"/",
		"/etc",
		"/etc/kubernetes",
		"/run/docker.sock",
		"/run/containerd/containerd.sock",
		"/run/crio/crio.sock",
		"/var/lib/kubelet",
		"/var/lib/etcd",
		"/var/log",
	}
	p := hostpath.Canonical(path)
	for _, s := range sensitive {
		if p == s {
			return true
		}
	}
	return false
}

// controlPlaneRoleLabels are the node labels that mark a control-plane node. The
// legacy "master" label is still present on clusters upgraded from pre-1.24.
var controlPlaneRoleLabels = []string{
	"node-role.kubernetes.io/control-plane",
	"node-role.kubernetes.io/master",
}

// clusterHasSchedulableControlPlaneNode reports whether the snapshot contains a
// control-plane node that ordinary workloads can land on, meaning it carries no
// NoSchedule taint for its control-plane role. This gates the node-escape
// continuation: on a properly tainted multi-node cluster an escaping tenant pod
// reaches a worker node, where no cluster PKI lives, so continuing to
// system:masters would be a false positive. Single-node clusters (kind, k3s,
// minikube, many dev clusters) leave the control-plane node schedulable, and
// there node root really is cluster-admin.
func clusterHasSchedulableControlPlaneNode(snapshot models.Snapshot) bool {
	for _, node := range snapshot.Resources.Nodes {
		if !isControlPlaneNode(node) {
			continue
		}
		if !hasControlPlaneNoScheduleTaint(node) {
			return true
		}
	}
	return false
}

// isControlPlaneNode reports whether a node carries a control-plane role label.
func isControlPlaneNode(node corev1.Node) bool {
	for _, label := range controlPlaneRoleLabels {
		if _, ok := node.Labels[label]; ok {
			return true
		}
	}
	return false
}

// hasControlPlaneNoScheduleTaint reports whether a node repels ordinary workloads
// via a NoSchedule (or NoExecute) taint on its control-plane role key.
func hasControlPlaneNoScheduleTaint(node corev1.Node) bool {
	for _, taint := range node.Spec.Taints {
		if !slices.Contains(controlPlaneRoleLabels, taint.Key) {
			continue
		}
		if taint.Effect == corev1.TaintEffectNoSchedule || taint.Effect == corev1.TaintEffectNoExecute {
			return true
		}
	}
	return false
}

// addControlPlaneEscapeEdges makes the node_escape sink traversable and links it
// onward, but only when a schedulable control-plane node exists. Root on such a
// node reads /etc/kubernetes/pki/ca.key (forge an O=system:masters client cert
// offline) and sa.key (forge a token for any ServiceAccount), and can drop a file
// into /etc/kubernetes/manifests to run a static pod that no admission controller
// ever sees.
func addControlPlaneEscapeEdges(graph *models.EscalationGraph, snapshot models.Snapshot) {
	if !clusterHasSchedulableControlPlaneNode(snapshot) {
		return
	}
	node, ok := graph.Nodes[sinkNodeEscape]
	if !ok {
		return
	}
	node.Traversable = true

	addEdge(graph, sinkNodeEscape, sinkSystemMasters, &models.EscalationEdge{
		Technique:   "KUBE-ESCAPE-CONTROLPLANE-001",
		Action:      "control_plane_pki_theft",
		Permission:  "root on a schedulable control-plane node",
		Description: "can read /etc/kubernetes/pki/ca.key and forge an O=system:masters client certificate offline",
	})
	addEdge(graph, sinkNodeEscape, sinkTokenMint, &models.EscalationEdge{
		Technique:   "KUBE-ESCAPE-CONTROLPLANE-001",
		Action:      "static_pod_admission_bypass",
		Permission:  "write access to /etc/kubernetes/manifests",
		Description: "can read sa.key to forge any ServiceAccount token, and drop static pods that bypass all admission control",
	})
}

// addSink registers a terminal target node in the graph.
func addSink(graph *models.EscalationGraph, id string, target models.EscalationTarget) {
	graph.Nodes[id] = &models.EscalationNode{ID: id, IsSink: true, Target: target}
}

// ensureNamespaceAdminSink lazily registers (and returns the ID of) the per-namespace
// "namespace-admin in <ns>" sink. Each namespace gets its own sink node so a subject
// with namespace-scoped grants in multiple namespaces produces one finding per namespace.
func ensureNamespaceAdminSink(graph *models.EscalationGraph, namespace string) string {
	id := sinkNamespaceAdminPrefix + namespace
	if _, ok := graph.Nodes[id]; !ok {
		graph.Nodes[id] = &models.EscalationNode{
			ID:     id,
			IsSink: true,
			// Namespace-admin is not a dead end: it implies control over every
			// identity co-located in the namespace. See addNamespaceAdminTokenTheftEdges.
			Traversable:     true,
			Target:          models.TargetNamespaceAdmin,
			TargetNamespace: namespace,
		}
	}
	return id
}

// ensureSubjectNode inserts a subject node into the graph if it does not already exist.
func ensureSubjectNode(graph *models.EscalationGraph, ref models.SubjectRef) {
	id := nodeID(ref)
	if _, ok := graph.Nodes[id]; ok {
		return
	}
	graph.Nodes[id] = &models.EscalationNode{
		ID:              id,
		Subject:         ref,
		IsSystem:        isSystemSubject(ref),
		IsControlPlane:  isControlPlaneSubject(ref),
		IsImplicitGroup: isImplicitGroup(ref),
	}
}

// isSystemSubject flags built-in control-plane identities by name prefix. These are
// neither traversed nor seeded: laundering a chain through the control plane's own
// built-in identities is a modeling artifact rather than an attack.
//
// The implicit groups are the exception. A grant to system:authenticated is held by
// every identity in the cluster, so it is the opposite of a control-plane identity,
// and treating it as one hid every such grant from path search.
//
// Note: external cloud-IAM nodes carry IDs prefixed "external:aws-iam:" (see
// cloud_edges.go) and never flow through ensureSubjectNode, so isSystemSubject
// is never asked about them. The "external:" prefix is therefore non-system by
// construction; the pathfinder skips them by checking node.IsExternal directly.
func isSystemSubject(ref models.SubjectRef) bool {
	return strings.HasPrefix(ref.Name, "system:") && !isImplicitGroup(ref)
}

// Implicit groups: the authenticator adds these to a request by itself, so no
// binding lists their members. system:unauthenticated is left out on purpose. It is
// carried only by anonymous requests, which are a different identity from any
// subject in the graph, so it cannot be modeled as a membership of one.
const (
	groupAuthenticated         = "system:authenticated"
	groupServiceAccounts       = "system:serviceaccounts"
	groupServiceAccountsPrefix = "system:serviceaccounts:"
)

// groupSystemMasters is the group the apiserver authorizes for every request before
// RBAC runs. Impersonating it is cluster-admin, which is why the impersonation edges
// route a grant that can name it straight to the system_masters sink.
const groupSystemMasters = "system:masters"

// isImplicitGroup reports whether ref is one of the groups the authenticator adds to
// requests on its own. See models.EscalationNode.IsImplicitGroup.
func isImplicitGroup(ref models.SubjectRef) bool {
	if ref.Kind != "Group" {
		return false
	}
	return ref.Name == groupAuthenticated || ref.Name == groupServiceAccounts ||
		strings.HasPrefix(ref.Name, groupServiceAccountsPrefix)
}

// implicitGroupsOf returns the implicit groups every request made as ref carries.
// A ServiceAccount token authenticates with system:serviceaccounts and the
// per-namespace group as well as system:authenticated. Any other authenticated
// identity gets system:authenticated; a Group node stands for its members, who are
// authenticated too. Impersonating an identity adds the same groups, so the
// membership holds however the attacker came to act as it.
func implicitGroupsOf(ref models.SubjectRef) []models.SubjectRef {
	authenticated := models.SubjectRef{Kind: "Group", Name: groupAuthenticated}
	switch ref.Kind {
	case "ServiceAccount":
		return []models.SubjectRef{
			authenticated,
			{Kind: "Group", Name: groupServiceAccounts},
			{Kind: "Group", Name: groupServiceAccountsPrefix + ref.Namespace},
		}
	case "User", "Group":
		return []models.SubjectRef{authenticated}
	}
	return nil
}

// addImplicitGroupMembershipEdges links each subject to the implicit groups it
// belongs to, so the rules granted to those groups become reachable from every
// member. Without it, a binding to system:serviceaccounts was invisible to path
// search: the group node was skipped as a system subject, and no binding names
// its members.
//
// The rules stay on the group node, and members reach them through one edge each,
// rather than every member receiving a copy of the rules. A copy would multiply a
// fan-out grant (create pods cluster-wide, say) into one edge per member per
// target, which grows with the square of the ServiceAccount count.
//
// The cost of that choice: a correlation edge that needs two grants, one held by
// the member and one by the group, is not detected, because no single node holds
// both halves.
//
// A group with no outbound edge gets no membership edges: reaching it leads
// nowhere. This runs last in BuildGraph so every builder has already added the
// group's own edges, and so a membership edge never wins a BFS tie against an edge
// that was there before it.
func addImplicitGroupMembershipEdges(graph *models.EscalationGraph) {
	hasOutbound := map[string]bool{}
	for _, edge := range graph.Edges {
		hasOutbound[edge.From] = true
	}

	memberIDs := make([]string, 0, len(graph.Nodes))
	for id, node := range graph.Nodes {
		if node.IsSink || node.IsExternal || node.IsSystem || node.IsImplicitGroup {
			continue
		}
		memberIDs = append(memberIDs, id)
	}
	sort.Strings(memberIDs)

	for _, memberID := range memberIDs {
		member := graph.Nodes[memberID].Subject
		for _, group := range implicitGroupsOf(member) {
			groupID := nodeID(group)
			if _, ok := graph.Nodes[groupID]; !ok || !hasOutbound[groupID] {
				continue
			}
			addEdge(graph, memberID, groupID, &models.EscalationEdge{
				Action:      "implicit_group_membership",
				Permission:  "member of " + group.Name,
				Description: fmt.Sprintf("is a member of %s, so every request it makes carries that group's grants", group.Name),
				// Acting as the member is what carries the group. A shell in a pod that
				// mounts no API token cannot authenticate as the ServiceAccount, so it
				// cannot use the group's grants either: zero Needs is FootholdIdentity.
			})
		}
	}
}

// isControlPlaneSubject flags a non-built-in ServiceAccount in a control-plane
// namespace. These are traversable intermediates but not path-search sources; see
// the IsControlPlane doc comment on models.EscalationNode for the reasoning.
func isControlPlaneSubject(ref models.SubjectRef) bool {
	if isSystemSubject(ref) || ref.Kind != "ServiceAccount" {
		return false
	}
	switch ref.Namespace {
	case "kube-system", "kube-public", "kube-node-lease":
		return true
	}
	return false
}

// Difficulty ratings for path scoring. See models.EscalationEdge.Difficulty.
const (
	difficultyEasy     = "easy"
	difficultyModerate = "moderate"
	difficultyHard     = "hard"
)

// actionDifficulty rates each edge action by how much has to go right beyond simply
// holding the grant. Anything absent defaults to moderate, which is the safe middle:
// a newly added edge never silently scores as trivially exploitable.
var actionDifficulty = map[string]string{
	// Pure RBAC: holding the grant is the whole exploit.
	"wildcard_permission":        difficultyEasy,
	"bound_to_cluster_admin":     difficultyEasy,
	"modify_role_binding":        difficultyEasy,
	"bind_or_escalate":           difficultyEasy,
	"impersonate":                difficultyEasy,
	"impersonate_system_masters": difficultyEasy,
	"impersonate_serviceaccount": difficultyEasy,
	"impersonate_user":           difficultyEasy,
	"impersonate_group":          difficultyEasy,
	"read_secrets":               difficultyEasy,
	"token_request":              difficultyEasy,
	"mint_arbitrary_token":       difficultyEasy,
	"secret_mint_token":          difficultyEasy,
	"csr_approve":                difficultyEasy,
	"apiservice_takeover":        difficultyEasy,
	"csr_nodeclient_autoapprove": difficultyEasy,
	"impersonate_node":           difficultyEasy,
	"node_token_request":         difficultyEasy,
	"node_secret_read":           difficultyEasy,
	"operator_reconcile":         difficultyEasy,
	"colocated_sa_token_theft":   difficultyEasy,
	"node_token_harvest":         difficultyEasy,
	"implicit_group_membership":  difficultyEasy,

	// Needs a workload to exist, be created, or land somewhere specific.
	"pod_create_token_theft":       difficultyModerate,
	"pod_exec":                     difficultyModerate,
	"ephemeral_container_inject":   difficultyModerate,
	"pod_image_hijack":             difficultyModerate,
	"namespace_psa_label_flip":     difficultyModerate,
	"endpointslice_write":          difficultyModerate,
	"service_backend_rewrite":      difficultyModerate,
	"control_plane_backend_hijack": difficultyModerate,
	"bootstrap_token_mint":         difficultyModerate,
	"pod_create_privileged_escape": difficultyModerate,
	"workload_create_token_theft":  difficultyModerate,
	"workload_hijack":              difficultyModerate,
	"workload_privileged_escape":   difficultyModerate,
	"pod_host_escape":              difficultyModerate,
	"mutating_policy_inject":       difficultyModerate,
	"nodes_proxy":                  difficultyModerate,
	"irsa_assume_role":             difficultyModerate,
	"aws_auth_admin":               difficultyModerate,
	"access_entry_admin":           difficultyModerate,
	"access_entry_secrets_read":    difficultyModerate,
	"control_plane_pki_theft":      difficultyModerate,
	"static_pod_admission_bypass":  difficultyModerate,

	// Needs attacker-controlled infrastructure, a timing window, or key material the
	// grant designates but the snapshot cannot confirm the holder has (csr_sign: the
	// signing CA key that makes an issued certificate authenticate).
	"node_drain_migrate": difficultyHard,
	// The kubelet rewrites the pod's status on its next sync (10 s), so the spoofed
	// address holds only while the attacker keeps re-writing it. The builder lowers
	// this to moderate when a selected Service publishes not-ready addresses and a
	// selected pod has no kubelet to correct it.
	"pod_status_ip_spoof":  difficultyHard,
	"imds_node_role_pivot": difficultyHard,
	"csr_sign":             difficultyHard,
	// CVE-2026-2270: beyond both write grants, the attacker must craft a
	// ControllerRevision patch reproducing the target namespace/spec and forge a
	// valid StatefulSet OwnerReference so garbage collection does not immediately
	// delete the cross-namespace pod (the advisory's own caveat).
	"statefulset_cross_namespace_pod": difficultyHard,
}

// difficultyForAction returns the rating for an action, defaulting to moderate.
func difficultyForAction(action string) string {
	if d, ok := actionDifficulty[action]; ok {
		return d
	}
	return difficultyModerate
}

// addEdge sets the endpoints on edge, rates its difficulty, and appends it to the
// graph. Rating happens here rather than at each of the two dozen call sites so a
// new edge cannot be added without one.
func addEdge(graph *models.EscalationGraph, from, to string, edge *models.EscalationEdge) {
	edge.From = from
	edge.To = to
	if edge.Difficulty == "" {
		edge.Difficulty = difficultyForAction(edge.Action)
	}
	// Like the difficulty rating, the node-of-choice foothold is stamped here so
	// every builder that lands an attacker-authored pod on node_escape carries it
	// without each call site having to remember. See nodeOfChoiceEscapes.
	if to == sinkNodeEscape && nodeOfChoiceEscapes[edge.Action] {
		edge.Grants = edgeGrants(edge) | models.FootholdNodeOfChoice
	}
	graph.Edges = append(graph.Edges, edge)
}

// podCreateTargets returns the candidate service accounts a subject can mount by
// creating pods: all SAs when cluster-scoped, or namespace-local otherwise.
//
// The cluster-scope branch flattens subjectsByNs in namespace-key sorted order,
// not by ranging the map directly. BFS walks graph.Edges in the order edges were
// appended (buildAdjacency preserves insertion order, and bfsToSinks walks
// adj[node] in it), so this order decides which of several equal-length chains a
// finding reports whenever two candidate targets tie. The values inside each
// namespace slice already come from iterating snapshot.Resources.ServiceAccounts,
// itself a stable slice, so sorting only the outer namespace keys is enough to make
// the whole flattened order deterministic.
func podCreateTargets(clusterScope bool, namespace string, subjectsByNs map[string][]models.SubjectRef) []models.SubjectRef {
	if clusterScope {
		namespaces := make([]string, 0, len(subjectsByNs))
		for ns := range subjectsByNs {
			namespaces = append(namespaces, ns)
		}
		sort.Strings(namespaces)
		var all []models.SubjectRef
		for _, ns := range namespaces {
			all = append(all, subjectsByNs[ns]...)
		}
		return all
	}
	return subjectsByNs[namespace]
}

// execTargets returns the ServiceAccounts an exec/attach or ephemeral-container
// grant can reach. A rule with resourceNames can only touch pods carrying those exact
// names, so it is scoped to the named pods' ServiceAccounts (a name that matches no
// pod in scope reaches nothing). An unrestricted rule reaches every SA that pods in
// scope actually run as, exactly as before.
//
// resourceNames on a namespaced subresource names a pod inside the rule's namespace;
// a cluster-scoped grant matches a named pod in any namespace. Iteration is over
// sorted namespaces and sorted names, and deduped by subject key, so edge order stays
// deterministic (BFS breaks ties on edge insertion order, see podCreateTargets).
func execTargets(
	rule permissions.EffectiveRule,
	clusterScope bool,
	podSAsByNs map[string][]models.SubjectRef,
	podSAsByName map[string]map[string]models.SubjectRef,
) []models.SubjectRef {
	if !rule.NameScoped() {
		return podCreateTargets(clusterScope, rule.Namespace, podSAsByNs)
	}

	namespaces := []string{rule.Namespace}
	if clusterScope {
		namespaces = make([]string, 0, len(podSAsByName))
		for ns := range podSAsByName {
			namespaces = append(namespaces, ns)
		}
		sort.Strings(namespaces)
	}
	names := append([]string(nil), rule.ResourceNames...)
	sort.Strings(names)

	seen := map[string]struct{}{}
	var out []models.SubjectRef
	for _, ns := range namespaces {
		byName := podSAsByName[ns]
		if byName == nil {
			continue
		}
		for _, name := range names {
			ref, ok := byName[name]
			if !ok {
				continue
			}
			if _, dup := seen[ref.Key()]; dup {
				continue
			}
			seen[ref.Key()] = struct{}{}
			out = append(out, ref)
		}
	}
	return out
}

// serviceAccountsByNamespace indexes known ServiceAccounts and guarantees each namespace has a "default" entry.
func serviceAccountsByNamespace(snapshot models.Snapshot) map[string][]models.SubjectRef {
	result := map[string][]models.SubjectRef{}
	for _, sa := range snapshot.Resources.ServiceAccounts {
		ref := models.SubjectRef{Kind: "ServiceAccount", Name: sa.Name, Namespace: sa.Namespace}
		result[sa.Namespace] = append(result[sa.Namespace], ref)
	}
	for _, ns := range snapshot.Resources.Namespaces {
		if !containsSubject(result[ns.Name], "default") {
			result[ns.Name] = append(result[ns.Name], models.SubjectRef{Kind: "ServiceAccount", Name: "default", Namespace: ns.Name})
		}
	}
	return result
}

// podServiceAccountsByNamespace indexes the distinct ServiceAccounts that pods actually mount, used as exec-target candidates.
func podServiceAccountsByNamespace(snapshot models.Snapshot) map[string][]models.SubjectRef {
	result := map[string][]models.SubjectRef{}
	seen := map[string]struct{}{}
	for _, pod := range snapshot.Resources.Pods {
		ref := podServiceAccount(pod)
		if _, ok := seen[ref.Key()]; ok {
			continue
		}
		seen[ref.Key()] = struct{}{}
		result[pod.Namespace] = append(result[pod.Namespace], ref)
	}
	return result
}

// podServiceAccountsByPodName indexes, per namespace, each pod name to the
// ServiceAccount that pod runs as. It backs the resourceNames-scoped branch of
// execTargets: a `create pods/exec` grant restricted to named pods reaches only those
// pods' identities.
func podServiceAccountsByPodName(snapshot models.Snapshot) map[string]map[string]models.SubjectRef {
	result := map[string]map[string]models.SubjectRef{}
	for _, pod := range snapshot.Resources.Pods {
		if pod.Name == "" {
			continue
		}
		if result[pod.Namespace] == nil {
			result[pod.Namespace] = map[string]models.SubjectRef{}
		}
		result[pod.Namespace][pod.Name] = podServiceAccount(pod)
	}
	return result
}

// containsSubject reports whether the slice already has a SubjectRef with the given name.
func containsSubject(refs []models.SubjectRef, name string) bool {
	for _, ref := range refs {
		if ref.Name == name {
			return true
		}
	}
	return false
}

// resourceAPIGroup maps a bare resource (or subresource) name to the API group it
// belongs to, so the graph's edge matchers can enforce the correct (apiGroup,
// resource) pair without every call site spelling the group out. Every resource the
// edge builders test is listed here; an unlisted resource defaults to the core group.
var resourceAPIGroup = map[string]string{
	// core group ("")
	"pods":                     "",
	"pods/exec":                "",
	"pods/attach":              "",
	"pods/ephemeralcontainers": "",
	"pods/portforward":         "",
	"pods/eviction":            "",
	"pods/status":              "",
	"services":                 "",
	"endpoints":                "",
	"secrets":                  "",
	"serviceaccounts":          "",
	"serviceaccounts/token":    "",
	"nodes":                    "",
	"nodes/proxy":              "",
	"nodes/status":             "",
	"users":                    "",
	"groups":                   "",
	"namespaces":               "",
	// rbac.authorization.k8s.io
	"roles":               "rbac.authorization.k8s.io",
	"clusterroles":        "rbac.authorization.k8s.io",
	"rolebindings":        "rbac.authorization.k8s.io",
	"clusterrolebindings": "rbac.authorization.k8s.io",
	// certificates.k8s.io
	"certificatesigningrequests":            "certificates.k8s.io",
	"certificatesigningrequests/approval":   "certificates.k8s.io",
	"certificatesigningrequests/status":     "certificates.k8s.io",
	"certificatesigningrequests/nodeclient": "certificates.k8s.io",
	// admissionregistration.k8s.io
	"mutatingadmissionpolicies":       "admissionregistration.k8s.io",
	"mutatingadmissionpolicybindings": "admissionregistration.k8s.io",
	// discovery.k8s.io
	"endpointslices": "discovery.k8s.io",
	// apiregistration.k8s.io
	"apiservices": "apiregistration.k8s.io",
}

// matchesResourceVerb reports whether a rule authorizes any of the given verbs on
// any of the given resources, honoring the resource's API group and the rule's
// resourceNames (see permissions.Grants). Call sites keep passing bare resource
// names; the group is resolved from resourceAPIGroup.
func matchesResourceVerb(rule permissions.EffectiveRule, resources, verbs []string) bool {
	targets := make([]permissions.ResourceTarget, 0, len(resources))
	for _, r := range resources {
		targets = append(targets, permissions.ResourceTarget{Group: resourceAPIGroup[r], Resource: r})
	}
	return rule.Grants(targets, verbs...)
}

// isFullWildcardRule reports whether a rule is the `*/*/*` shape: a literal "*" on
// each of verbs, resources and API groups. A holder of such a rule is already
// cluster-admin, so the graph models it with the single KUBE-PRIVESC-017 edge rather
// than re-deriving every technique the wildcard happens to cover.
//
// Only those three axes are consulted. resourceNames and nonResourceURLs are
// deliberately ignored: folding them in would change which rules count as wildcards
// and therefore which subjects the suppression applies to. The check is also per
// rule, never per subject: one wildcard rule must not silence the narrow rules a
// subject holds alongside it.
func isFullWildcardRule(rule permissions.EffectiveRule) bool {
	return hasAll(rule.Verbs, "*") && hasAll(rule.Resources, "*") && hasAll(rule.APIGroups, "*")
}

// hasAll reports whether every expected value is present in values (or values contains a wildcard).
func hasAll(values []string, expected ...string) bool {
	if slices.Contains(values, "*") {
		return true
	}
	for _, e := range expected {
		if !slices.Contains(values, e) {
			return false
		}
	}
	return true
}

// verbResource formats a rule's verbs together with a resource label for display in edge Permission strings.
func verbResource(rule permissions.EffectiveRule, resourceLabel string) string {
	verbs := strings.Join(rule.Verbs, ",")
	return fmt.Sprintf("%s %s", verbs, resourceLabel)
}

// subjectRef converts an rbacv1.Subject to a SubjectRef, defaulting an empty ServiceAccount namespace to fallbackNamespace.
func subjectRef(subject rbacv1.Subject, fallbackNamespace string) models.SubjectRef {
	ref := models.SubjectRef{Kind: subject.Kind, Name: subject.Name}
	if subject.Kind == "ServiceAccount" {
		ref.Namespace = subject.Namespace
		if ref.Namespace == "" {
			ref.Namespace = fallbackNamespace
		}
	}
	return ref
}
