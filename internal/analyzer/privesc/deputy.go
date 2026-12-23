// Package privesc: confused-deputy edges. A subject that cannot escalate directly
// may still be able to write a custom resource that a privileged controller then
// reconciles on its behalf. The controller is the deputy: it holds the permissions,
// the attacker supplies the instructions.
package privesc

import (
	"fmt"
	"slices"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/models"
	"github.com/0hardik1/kubesplaining/internal/permissions"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/version"
)

// deputyEffect is what the writer of a catalogued custom resource gets from the
// controller. It decides where the operator_reconcile edge ends. Only
// deputyControllerPower ends at the controller itself: a controller that is
// cluster-admin does not make every writer of its custom resources cluster-admin.
type deputyEffect int

const (
	// deputyControllerPower: the controller carries out the writer's instructions
	// with its own permissions, so the writer gets all of them.
	deputyControllerPower deputyEffect = iota
	// deputyNamespaceIdentity: the controller impersonates a ServiceAccount that the
	// writer names in the namespace of the custom resource. The writer gets that
	// identity, but no credential for it. A writer whose grant covers the controller's
	// own namespace can name the controller's ServiceAccount, and so gets all of it.
	deputyNamespaceIdentity
	// deputyNamespacePod: the controller starts a pod that the writer defines, in the
	// namespace of the custom resource, as a ServiceAccount that the writer names.
	// This is the same position as `create pods` in that namespace.
	deputyNamespacePod
	// deputyPrometheusToken: the Prometheus server sends a file of its own pod, such
	// as its ServiceAccount token, to a target that the writer selects.
	deputyPrometheusToken
)

// deputyReach says where a custom resource has to be for the controller to act on it.
// The zero value is every namespace.
type deputyReach int

const (
	// deputyControllerNamespace: only an object in the controller's own namespace
	// steers it.
	deputyControllerNamespace deputyReach = iota + 1
	// deputyClusterScoped: the kind is cluster-scoped. A RoleBinding to a ClusterRole
	// that lists the kind grants nothing, so only a ClusterRoleBinding counts.
	deputyClusterScoped
)

// operatorEntry maps one attacker-writable custom resource to the controller
// ServiceAccount that reconciles it.
type operatorEntry struct {
	group       string
	resources   []string
	verbs       []string // write verbs that steer the controller; nil means deputyVerbs
	saNamespace string
	saName      string
	effect      deputyEffect
	reach       deputyReach
	// impersonationFlag names the controller argument that makes it impersonate a
	// ServiceAccount from the namespace of the custom resource. When every Deployment
	// of the controller sets it, the entry's effect becomes deputyNamespaceIdentity.
	impersonationFlag string
	// image and closedIn drop the entry when every Deployment of the controller runs an
	// image whose name contains image at version closedIn or later, the first release
	// in which the write no longer steers the controller. An unknown version (no
	// Deployment in the snapshot, a digest-only image) keeps the entry.
	image    string
	closedIn string
	// gains describes, in one clause, what the reconciler will do on the
	// attacker's behalf. Used verbatim in the edge description.
	gains string
}

// operatorCatalog lists controllers whose custom resources are attacker-steerable:
// the CR names a source of manifests, a script, a file path, or a target identity
// that the controller then acts on.
//
// Kept RBAC-only on purpose: a grant on these (group, resource) pairs is visible in
// permissions.Aggregate without collecting CRDs or the custom resources themselves.
// The precision gate is activeDeputies requiring the controller SA to exist.
//
// Two kinds are left out on purpose, because their controllers do not act for the
// writer beyond the writer's own namespace:
//
//   - cert-manager.io certificates: the controller writes one signed certificate to a
//     Secret next to the Certificate. That leads further only when the issuer's CA is
//     one that the API server trusts for client certificates, which RBAC cannot show.
//   - external-secrets.io externalsecrets: the controller copies a value from an
//     external store to a Secret next to the ExternalSecret. What the value is worth
//     depends on the store, which RBAC cannot show either.
//
// Charts for both aggregate write access into the built-in `edit` role, so an edge to
// the controller here reports every namespace editor as cluster-admin.
var operatorCatalog = []operatorEntry{
	{group: "kustomize.toolkit.fluxcd.io", resources: []string{"kustomizations"}, saNamespace: "flux-system", saName: "kustomize-controller",
		impersonationFlag: "default-service-account",
		gains:             "applies arbitrary manifests from an attacker-controlled source"},
	{group: "helm.toolkit.fluxcd.io", resources: []string{"helmreleases"}, saNamespace: "flux-system", saName: "helm-controller",
		impersonationFlag: "default-service-account",
		gains:             "installs an attacker-authored Helm chart"},
	// A Flux source only names a repository. The controller that fetches it does
	// nothing else for the writer, so the deputy is the kustomize-controller that
	// applies the content, and only for a source that a Kustomization already reads:
	// hence no `create`. `flux bootstrap` makes such a pair in the Flux namespace. A
	// pair in another namespace is not visible without the custom resources.
	{group: "source.toolkit.fluxcd.io", resources: []string{"gitrepositories", "ocirepositories"}, verbs: []string{"update", "patch"},
		saNamespace: "flux-system", saName: "kustomize-controller", reach: deputyControllerNamespace,
		gains: "applies the manifests of a cluster source that the attacker can point at another repository"},
	// Outside the Argo CD namespace, an Application needs an administrator to enable
	// that namespace and an AppProject that admits it, and the AppProject then limits
	// it. Inside the namespace it can name any project, `default` included.
	{group: "argoproj.io", resources: []string{"applications", "applicationsets"}, saNamespace: "argocd", saName: "argocd-application-controller",
		reach: deputyControllerNamespace,
		gains: "syncs an attacker-controlled Git repository into the cluster"},
	{group: "argoproj.io", resources: []string{"workflows"}, saNamespace: "argo", saName: "argo-workflow-controller",
		effect: deputyNamespacePod,
		gains:  "runs an attacker-authored workflow pod"},
	// Velero reads Restores from its own namespace only.
	{group: "velero.io", resources: []string{"restores"}, saNamespace: "velero", saName: "velero",
		reach: deputyControllerNamespace,
		gains: "restores attacker-selected objects, including RBAC, from a backup"},
	{group: "tekton.dev", resources: []string{"pipelineruns"}, saNamespace: "tekton-pipelines", saName: "tekton-pipelines-controller",
		effect: deputyNamespacePod,
		gains:  "runs an attacker-authored pipeline step"},
	{group: "monitoring.coreos.com", resources: []string{"servicemonitors"}, saNamespace: "monitoring", saName: "prometheus-operator",
		effect: deputyPrometheusToken,
		gains:  "makes Prometheus send the file named in bearerTokenFile to an attacker-chosen target"},
	// Kyverno: a `generate` rule makes the controller create any resource the
	// policy author spells out, including RoleBindings and pods, with the
	// controller's own cluster-wide permissions; a `mutateExisting` rule rewrites
	// objects already in the cluster. Since Kyverno 1.10 both run in the
	// background controller; before that, in the single `kyverno` ServiceAccount.
	// Kyverno 1.20 no longer runs kyverno.io policies.
	{group: "kyverno.io", resources: []string{"clusterpolicies"}, saNamespace: "kyverno", saName: "kyverno-background-controller",
		reach: deputyClusterScoped, image: "kyverno/", closedIn: "1.20.0", gains: kyvernoClusterPolicyGains},
	{group: "kyverno.io", resources: []string{"clusterpolicies"}, saNamespace: "kyverno", saName: "kyverno",
		reach: deputyClusterScoped, image: "kyverno/", closedIn: "1.20.0", gains: kyvernoClusterPolicyGains},
	// A namespaced Policy also runs with the controller's identity, and Kyverno only
	// checks in code that it stays in its namespace. Several releases had ways around
	// that check (GHSA-5qq8-67g6-4h2w, GHSA-3xfv-vq8x-qhg4); 1.19.2 closes the last
	// known one.
	{group: "kyverno.io", resources: []string{"policies"}, saNamespace: "kyverno", saName: "kyverno-background-controller",
		image: "kyverno/", closedIn: "1.19.2", gains: kyvernoPolicyGains},
	{group: "kyverno.io", resources: []string{"policies"}, saNamespace: "kyverno", saName: "kyverno",
		image: "kyverno/", closedIn: "1.19.2", gains: kyvernoPolicyGains},
}

const (
	kyvernoClusterPolicyGains = "generates attacker-authored resources (RoleBindings, pods, Secrets) or rewrites existing ones through a generate / mutateExisting rule"
	kyvernoPolicyGains        = "runs a namespaced Policy whose API calls can leave the namespace of the Policy (GHSA-3xfv-vq8x-qhg4, fixed in Kyverno 1.19.2)"
)

// prometheusPodLabel is on every pod that prometheus-operator starts for a Prometheus
// or PrometheusAgent resource.
const prometheusPodLabel = "operator.prometheus.io/name"

// deputyVerbs are the write verbs that let a subject steer a reconciler.
var deputyVerbs = []string{"create", "update", "patch"}

// controller returns the ServiceAccount that reconciles the entry's kinds.
func (e operatorEntry) controller() models.SubjectRef {
	return models.SubjectRef{Kind: "ServiceAccount", Name: e.saName, Namespace: e.saNamespace}
}

// steeredBy reports whether rule lets its holder write one of the entry's kinds in a
// place where the controller acts on it.
func (e operatorEntry) steeredBy(rule permissions.EffectiveRule) bool {
	switch e.reach {
	case deputyControllerNamespace:
		if rule.Namespace != "" && rule.Namespace != e.saNamespace {
			return false
		}
	case deputyClusterScoped:
		if rule.Namespace != "" {
			return false
		}
	}
	verbs := e.verbs
	if verbs == nil {
		verbs = deputyVerbs
	}
	targets := make([]permissions.ResourceTarget, 0, len(e.resources))
	for _, resource := range e.resources {
		targets = append(targets, permissions.InGroup(e.group, resource))
	}
	return rule.Grants(targets, verbs...)
}

// activeDeputies returns the catalog entries that apply to this cluster, with their
// effect adjusted to how the controller is configured.
//
// An entry applies only when the controller SA exists as a node in the graph, meaning
// the operator is genuinely installed. A stray Role granting verbs on a CRD that
// nothing serves produces no edge.
func activeDeputies(graph *models.EscalationGraph, snapshot models.Snapshot) []operatorEntry {
	var active []operatorEntry
	for _, entry := range operatorCatalog {
		if _, installed := graph.Nodes[nodeID(entry.controller())]; !installed {
			continue
		}
		specs := deploymentPodSpecs(snapshot, entry.controller())
		if entry.closedIn != "" && allPodSpecs(specs, func(spec corev1.PodSpec) bool {
			return runsImageAtLeast(spec, entry.image, entry.closedIn)
		}) {
			continue
		}
		if entry.impersonationFlag != "" && allPodSpecs(specs, func(spec corev1.PodSpec) bool {
			return setsFlag(spec, entry.impersonationFlag)
		}) {
			entry.effect = deputyNamespaceIdentity
		}
		active = append(active, entry)
	}
	return active
}

// addConfusedDeputyEdges emits an operator_reconcile bridge from a subject that can
// write a catalogued custom resource to what the controller gives that writer: the
// controller ServiceAccount itself, or the narrower identity named by the entry's
// effect. The node at the far end supplies its own outbound edges, which is where the
// escalation actually lands, so this bridge only ever lengthens an existing chain. The
// one exception is a pod the controller starts in a namespace that admits privileged
// pods, which reaches the node directly.
func addConfusedDeputyEdges(
	graph *models.EscalationGraph,
	subject models.SubjectRef,
	rules []permissions.EffectiveRule,
	deputies []operatorEntry,
	subjectsByNs map[string][]models.SubjectRef,
	privilegedNamespaces map[string]bool,
	prometheusServers []models.SubjectRef,
) {
	for _, entry := range deputies {
		controller := entry.controller()
		if controller.Key() == subject.Key() {
			continue
		}
		steer := fmt.Sprintf("can steer %s/%s, which %s", entry.saNamespace, entry.saName, entry.gains)

		// One bridge per distinct granting binding, not one per (subject, target). See
		// the matching comment in addPrivilegedPodCreateEdges: two bindings granting the
		// same write have to appear as two edges, or cutting one wrongly reports the bridge
		// closed while the other binding still steers the controller.
		emitted := map[cutKey]bool{}
		for _, rule := range rules {
			if !entry.steeredBy(rule) {
				continue
			}
			key := cutKey{binding: rule.SourceBinding, namespace: rule.Namespace}
			if emitted[key] {
				continue
			}
			emitted[key] = true

			add := func(to, description, difficulty string, grants models.Foothold) {
				addEdge(graph, nodeID(subject), to, &models.EscalationEdge{
					Technique:        "KUBE-CONFUSED-DEPUTY-001",
					Action:           "operator_reconcile",
					Permission:       fmt.Sprintf("write %s.%s", entry.resources[0], entry.group),
					Description:      description,
					Difficulty:       difficulty,
					Grants:           grants,
					SourceBinding:    rule.SourceBinding,
					SourceRole:       rule.SourceRole,
					BindingNamespace: rule.Namespace,
				})
			}

			clusterScope := rule.Namespace == ""
			ownNamespace := clusterScope || rule.Namespace == entry.saNamespace
			if entry.effect == deputyControllerPower || (entry.effect == deputyNamespaceIdentity && ownNamespace) {
				add(nodeID(controller), steer, difficultyEasy, models.FootholdIdentity)
				continue
			}
			// The narrower effects fan out. A full `*/*/*` holder is already
			// cluster-admin in one hop (KUBE-PRIVESC-017), so it gets none of them.
			if isFullWildcardRule(rule) {
				continue
			}

			targets := podCreateTargets(clusterScope, rule.Namespace, subjectsByNs)
			if entry.effect == deputyPrometheusToken {
				targets = prometheusServers
			}
			for _, target := range targets {
				if target.Key() == subject.Key() {
					continue
				}
				ensureSubjectNode(graph, target)
				to, as := nodeID(target), target.Namespace+"/"+target.Name
				switch entry.effect {
				case deputyNamespaceIdentity:
					add(to, steer+", as ServiceAccount "+as, difficultyEasy, models.FootholdIdentity)
				case deputyNamespacePod:
					// Same position and same work as pod_create_token_theft.
					add(to, steer+", as ServiceAccount "+as, difficultyModerate,
						models.FootholdIdentity|models.FootholdToken|models.FootholdNewPod)
				case deputyPrometheusToken:
					add(to, steer+", such as the token of ServiceAccount "+as, difficultyModerate,
						models.FootholdIdentity|models.FootholdToken)
				}
			}
			if entry.effect == deputyNamespacePod && podCreateAllowsPrivileged(clusterScope, rule.Namespace, privilegedNamespaces) {
				// The writer also sets the pod's nodeSelector and tolerations.
				add(sinkNodeEscape, steer+", in a privileged pod that escapes to the node", difficultyModerate,
					models.FootholdIdentity|models.FootholdNodeOfChoice)
			}
		}
	}
}

// prometheusServerAccounts returns the ServiceAccounts of the running pods that
// prometheus-operator manages and that mount an API token, sorted and deduplicated.
func prometheusServerAccounts(snapshot models.Snapshot, tokenMounted map[string]bool) []models.SubjectRef {
	byKey := map[string]models.SubjectRef{}
	for _, pod := range snapshot.Resources.Pods {
		if pod.Labels[prometheusPodLabel] == "" {
			continue
		}
		if ref := podServiceAccount(pod); tokenMounted[ref.Key()] {
			byKey[ref.Key()] = ref
		}
	}
	refs := make([]models.SubjectRef, 0, len(byKey))
	for _, ref := range byKey {
		refs = append(refs, ref)
	}
	slices.SortFunc(refs, func(a, b models.SubjectRef) int { return strings.Compare(a.Key(), b.Key()) })
	return refs
}

// deploymentPodSpecs returns the pod templates of the Deployments that run as sa.
func deploymentPodSpecs(snapshot models.Snapshot, sa models.SubjectRef) []corev1.PodSpec {
	var specs []corev1.PodSpec
	for _, deployment := range snapshot.Resources.Deployments {
		spec := deployment.Spec.Template.Spec
		if deployment.Namespace == sa.Namespace && spec.ServiceAccountName == sa.Name {
			specs = append(specs, spec)
		}
	}
	return specs
}

// allPodSpecs reports whether specs is non-empty and check holds for each of them. Both
// callers hide a route when it returns true, so one controller shard without the
// setting, or no Deployment to read, has to leave the route in place.
func allPodSpecs(specs []corev1.PodSpec, check func(corev1.PodSpec) bool) bool {
	return len(specs) > 0 && !slices.ContainsFunc(specs, func(spec corev1.PodSpec) bool { return !check(spec) })
}

// setsFlag reports whether a container of spec passes flag a non-empty value, written
// as `--flag=value` or as `--flag value`.
func setsFlag(spec corev1.PodSpec, flag string) bool {
	for _, container := range spec.Containers {
		args := slices.Concat(container.Command, container.Args)
		for i, arg := range args {
			name, value, inline := strings.Cut(arg, "=")
			if name != "--"+flag && name != "-"+flag {
				continue
			}
			if !inline && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				value = args[i+1]
			}
			if value != "" {
				return true
			}
		}
	}
	return false
}

// runsImageAtLeast reports whether spec has a container whose image name contains name,
// and every such container carries a version tag of minimum or later. A suffix on the
// tag is ignored, because vendor builds add one to the release that they rebuild.
func runsImageAtLeast(spec corev1.PodSpec, name, minimum string) bool {
	found := false
	for _, container := range spec.Containers {
		image, _, _ := strings.Cut(container.Image, "@")
		if !strings.Contains(image, name) {
			continue
		}
		found = true
		_, tag, tagged := strings.Cut(image[strings.LastIndex(image, "/")+1:], ":")
		if !tagged {
			return false
		}
		v, err := version.ParseGeneric(tag)
		if err != nil || v.LessThan(version.MustParseGeneric(minimum)) {
			return false
		}
	}
	return found
}
