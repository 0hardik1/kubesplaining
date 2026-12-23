package privesc

import (
	"slices"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/models"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

// fluxSnapshot builds a snapshot where a tenant SA can create Flux Kustomizations.
// installController controls whether the reconciling controller SA actually exists,
// which is the precision gate for the whole edge family.
func fluxSnapshot(installController bool) models.Snapshot {
	snapshot := models.Snapshot{}
	snapshot.Resources.Namespaces = []corev1.Namespace{
		{ObjectMeta: objectMeta("tenant", "")},
		{ObjectMeta: objectMeta("flux-system", "")},
	}
	snapshot.Resources.Roles = []rbacv1.Role{{
		ObjectMeta: objectMeta("gitops", "tenant"),
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{"kustomize.toolkit.fluxcd.io"},
			Resources: []string{"kustomizations"},
			Verbs:     []string{"create", "patch"},
		}},
	}}
	snapshot.Resources.RoleBindings = []rbacv1.RoleBinding{{
		ObjectMeta: objectMeta("gitops-rb", "tenant"),
		RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "gitops"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "dev-deployer", Namespace: "tenant"}},
	}}
	if installController {
		snapshot.Resources.ServiceAccounts = []corev1.ServiceAccount{
			{ObjectMeta: objectMeta("kustomize-controller", "flux-system")},
		}
		snapshot.Resources.ClusterRoleBindings = []rbacv1.ClusterRoleBinding{{
			ObjectMeta: objectMeta("flux-crb", ""),
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
			Subjects: []rbacv1.Subject{
				{Kind: "ServiceAccount", Name: "kustomize-controller", Namespace: "flux-system"},
			},
		}}
	}
	return snapshot
}

// TestConfusedDeputyBridgesToControllerSA proves a tenant holding no dangerous
// Kubernetes verb of its own still reaches cluster-admin by steering a reconciler.
func TestConfusedDeputyBridgesToControllerSA(t *testing.T) {
	t.Parallel()

	graph := BuildGraph(fluxSnapshot(true))
	paths := FindPaths(graph, 5)

	var found bool
	for _, p := range paths {
		if p.Source.Name == "dev-deployer" && p.Target == models.TargetClusterAdmin &&
			len(p.Hops) >= 2 && p.Hops[0].Action == "operator_reconcile" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want dev-deployer -> kustomize-controller -> cluster_admin; paths: %+v", paths)
	}
}

// TestConfusedDeputyRequiresInstalledController is the precision gate: a stray RBAC
// grant on a CRD that no operator serves must produce nothing.
func TestConfusedDeputyRequiresInstalledController(t *testing.T) {
	t.Parallel()

	graph := BuildGraph(fluxSnapshot(false))
	for _, edge := range graph.Edges {
		if edge.Action == "operator_reconcile" {
			t.Fatalf("emitted an operator_reconcile edge with no controller SA installed: %+v", edge)
		}
	}
}

// TestConfusedDeputyEmitsBridgePerBinding is the same property for the operator bridge:
// one subject granted write on a catalogued custom resource by two bindings must produce
// two operator_reconcile edges, so the cut-resilient pass sees the second binding still
// steers the controller when the first is cut.
func TestConfusedDeputyEmitsBridgePerBinding(t *testing.T) {
	t.Parallel()

	snapshot := models.Snapshot{}
	snapshot.Resources.Namespaces = []corev1.Namespace{
		{ObjectMeta: objectMeta("tenant", "")},
		{ObjectMeta: objectMeta("flux-system", "")},
	}
	snapshot.Resources.ServiceAccounts = []corev1.ServiceAccount{
		{ObjectMeta: objectMeta("kustomize-controller", "flux-system")},
	}
	snapshot.Resources.ClusterRoleBindings = []rbacv1.ClusterRoleBinding{{
		ObjectMeta: objectMeta("flux-crb", ""),
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects: []rbacv1.Subject{
			{Kind: "ServiceAccount", Name: "kustomize-controller", Namespace: "flux-system"},
		},
	}}
	snapshot.Resources.Roles = []rbacv1.Role{
		{
			ObjectMeta: objectMeta("gitops-a", "tenant"),
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"kustomize.toolkit.fluxcd.io"},
				Resources: []string{"kustomizations"},
				Verbs:     []string{"create"},
			}},
		},
		{
			ObjectMeta: objectMeta("gitops-b", "tenant"),
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"kustomize.toolkit.fluxcd.io"},
				Resources: []string{"kustomizations"},
				Verbs:     []string{"patch"},
			}},
		},
	}
	snapshot.Resources.RoleBindings = []rbacv1.RoleBinding{
		{
			ObjectMeta: objectMeta("gitops-rb-a", "tenant"),
			RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "gitops-a"},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "dev-deployer", Namespace: "tenant"}},
		},
		{
			ObjectMeta: objectMeta("gitops-rb-b", "tenant"),
			RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "gitops-b"},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "dev-deployer", Namespace: "tenant"}},
		},
	}

	graph := BuildGraph(snapshot)

	const subjectID = "subject:ServiceAccount/tenant/dev-deployer"
	const controllerID = "subject:ServiceAccount/flux-system/kustomize-controller"
	bindings := map[string]bool{}
	var count int
	for _, edge := range graph.Edges {
		if edge.From != subjectID || edge.To != controllerID || edge.Action != "operator_reconcile" {
			continue
		}
		count++
		bindings[edge.SourceBinding] = true
	}
	if count != 2 {
		t.Fatalf("want 2 operator_reconcile edges, got %d (edges=%+v)", count, graph.Edges)
	}
	for _, want := range []string{"gitops-rb-a", "gitops-rb-b"} {
		if !bindings[want] {
			t.Errorf("no operator_reconcile edge stamped with binding %q; got %v", want, bindings)
		}
	}
}

// TestConfusedDeputyKyvernoPolicyWriter pins the Kyverno catalog entry: a tenant
// that can write kyverno.io Policies in its own namespace bridges to the Kyverno
// background controller when that controller is installed, and to nothing when
// Kyverno is absent. Generate rules in a namespaced Policy still run with the
// controller's identity, and with no Kyverno Deployment in the snapshot the version
// is unknown, so the route has to stay.
func TestConfusedDeputyKyvernoPolicyWriter(t *testing.T) {
	t.Parallel()

	build := func(installed bool) models.Snapshot {
		snapshot := models.Snapshot{}
		snapshot.Resources.Namespaces = []corev1.Namespace{
			{ObjectMeta: objectMeta("tenant", "")},
			{ObjectMeta: objectMeta("kyverno", "")},
		}
		snapshot.Resources.Roles = []rbacv1.Role{{
			ObjectMeta: objectMeta("policy-author", "tenant"),
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"kyverno.io"},
				Resources: []string{"policies"},
				Verbs:     []string{"create"},
			}},
		}}
		snapshot.Resources.RoleBindings = []rbacv1.RoleBinding{{
			ObjectMeta: objectMeta("policy-author-rb", "tenant"),
			RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "policy-author"},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "tenant-dev", Namespace: "tenant"}},
		}}
		if installed {
			snapshot.Resources.ServiceAccounts = []corev1.ServiceAccount{
				{ObjectMeta: objectMeta("kyverno-background-controller", "kyverno")},
			}
			snapshot.Resources.ClusterRoleBindings = []rbacv1.ClusterRoleBinding{{
				ObjectMeta: objectMeta("kyverno-crb", ""),
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "kyverno-background-controller", Namespace: "kyverno"}},
			}}
		}
		return snapshot
	}

	paths := FindPaths(BuildGraph(build(true)), 5)
	var found bool
	for _, p := range paths {
		if p.Source.Name == "tenant-dev" && p.Target == models.TargetClusterAdmin &&
			len(p.Hops) >= 2 && p.Hops[0].Action == "operator_reconcile" &&
			p.Hops[0].ToSubject.Name == "kyverno-background-controller" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want tenant-dev -> kyverno-background-controller -> cluster_admin; paths: %+v", paths)
	}

	for _, p := range FindPaths(BuildGraph(build(false)), 5) {
		if p.Source.Name == "tenant-dev" {
			t.Fatalf("Kyverno not installed: unexpected path %+v", p)
		}
	}
}

// deputyCase describes one cluster for TestConfusedDeputyEffects: an installed
// controller, bound to cluster-admin, and one grant that tenant/dev holds.
type deputyCase struct {
	name       string
	controller string // namespace/name of the controller ServiceAccount
	group      string
	resource   string
	verbs      []string // nil means create
	grantIn    string   // namespace of the RoleBinding, "" for a ClusterRoleBinding
	restricted bool     // every namespace enforces the restricted Pod Security level
	pods       []corev1.PodSpec
	servers    []corev1.Pod
	want       []string // edge targets, as namespace/name or as a sink ID
}

// snapshot builds the cluster. tenant/builder, other/reader and the controller are the
// ServiceAccounts that a narrower effect can reach. pods are the pod templates of the
// controller's Deployments.
func (c deputyCase) snapshot() models.Snapshot {
	controllerNamespace, controllerName, _ := strings.Cut(c.controller, "/")
	verbs := c.verbs
	if verbs == nil {
		verbs = []string{"create"}
	}
	rules := []rbacv1.PolicyRule{{APIGroups: []string{c.group}, Resources: []string{c.resource}, Verbs: verbs}}
	dev := []rbacv1.Subject{{Kind: "ServiceAccount", Name: "dev", Namespace: "tenant"}}

	snapshot := models.Snapshot{}
	for _, name := range []string{"tenant", "other", controllerNamespace} {
		ns := corev1.Namespace{ObjectMeta: objectMeta(name, "")}
		if c.restricted {
			ns.Labels = map[string]string{"pod-security.kubernetes.io/enforce": "restricted"}
		}
		snapshot.Resources.Namespaces = append(snapshot.Resources.Namespaces, ns)
	}
	snapshot.Resources.ServiceAccounts = []corev1.ServiceAccount{
		{ObjectMeta: objectMeta("dev", "tenant")},
		{ObjectMeta: objectMeta("builder", "tenant")},
		{ObjectMeta: objectMeta("reader", "other")},
		{ObjectMeta: objectMeta(controllerName, controllerNamespace)},
	}
	snapshot.Resources.ClusterRoles = []rbacv1.ClusterRole{
		{ObjectMeta: objectMeta("cr-writer", ""), Rules: rules},
		{ObjectMeta: objectMeta("cluster-admin", ""), Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
		}},
	}
	snapshot.Resources.ClusterRoleBindings = []rbacv1.ClusterRoleBinding{{
		ObjectMeta: objectMeta("controller-admin", ""),
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: controllerName, Namespace: controllerNamespace}},
	}}
	roleRef := rbacv1.RoleRef{Kind: "ClusterRole", Name: "cr-writer"}
	if c.grantIn == "" {
		snapshot.Resources.ClusterRoleBindings = append(snapshot.Resources.ClusterRoleBindings,
			rbacv1.ClusterRoleBinding{ObjectMeta: objectMeta("writer", ""), RoleRef: roleRef, Subjects: dev})
	} else {
		snapshot.Resources.RoleBindings = []rbacv1.RoleBinding{
			{ObjectMeta: objectMeta("writer", c.grantIn), RoleRef: roleRef, Subjects: dev},
		}
	}
	for _, spec := range c.pods {
		spec.ServiceAccountName = controllerName
		deployment := appsv1.Deployment{ObjectMeta: objectMeta(controllerName, controllerNamespace)}
		deployment.Spec.Template.Spec = spec
		snapshot.Resources.Deployments = append(snapshot.Resources.Deployments, deployment)
	}
	snapshot.Resources.Pods = c.servers
	return snapshot
}

// deputyEdges returns the operator_reconcile edges that leave tenant/dev.
func deputyEdges(graph *models.EscalationGraph) []*models.EscalationEdge {
	var edges []*models.EscalationEdge
	for _, edge := range graph.Edges {
		if edge.From == "subject:ServiceAccount/tenant/dev" && edge.Action == "operator_reconcile" {
			edges = append(edges, edge)
		}
	}
	return edges
}

func argsPod(args ...string) corev1.PodSpec {
	return corev1.PodSpec{Containers: []corev1.Container{{Name: "manager", Args: args}}}
}

func imagePod(image string) corev1.PodSpec {
	return corev1.PodSpec{Containers: []corev1.Container{{Name: "kyverno", Image: image}}}
}

// prometheusPod is a pod that runs as monitoring/prometheus-k8s.
func prometheusPod(managed, mountsToken bool) corev1.Pod {
	pod := corev1.Pod{ObjectMeta: objectMeta("prometheus-k8s-0", "monitoring")}
	pod.Spec.ServiceAccountName = "prometheus-k8s"
	pod.Spec.AutomountServiceAccountToken = &mountsToken
	if managed {
		pod.Labels = map[string]string{prometheusPodLabel: "k8s"}
	}
	return pod
}

// TestConfusedDeputyEffects pins where the bridge of each catalog entry ends. The
// controller is cluster-admin in every case, so an edge to the controller is a claim
// that the writer is cluster-admin too. Only the cases that name the controller may
// make that claim.
func TestConfusedDeputyEffects(t *testing.T) {
	t.Parallel()

	const (
		kustomize  = "flux-system/kustomize-controller"
		fluxGroup  = "kustomize.toolkit.fluxcd.io"
		argoCD     = "argocd/argocd-application-controller"
		workflows  = "argo/argo-workflow-controller"
		tekton     = "tekton-pipelines/tekton-pipelines-controller"
		promOp     = "monitoring/prometheus-operator"
		kyverno    = "kyverno/kyverno-background-controller"
		oldKyverno = "kyverno/kyverno"
	)
	// Every namespace has a `default` ServiceAccount too.
	inTenant := []string{"tenant/builder", "tenant/default"}
	everywhere := append([]string{"other/reader", "other/default"}, inTenant...)
	hardened := []corev1.PodSpec{argsPod("--watch-all-namespaces=true", "--default-service-account=default")}

	cases := []deputyCase{
		// Flux applies manifests as itself, unless it has a default ServiceAccount.
		{name: "flux default", controller: kustomize, group: fluxGroup, resource: "kustomizations", grantIn: "tenant",
			pods: []corev1.PodSpec{argsPod("--watch-all-namespaces=true")}, want: []string{kustomize}},
		{name: "flux helm default", controller: "flux-system/helm-controller", group: "helm.toolkit.fluxcd.io", resource: "helmreleases", grantIn: "tenant",
			want: []string{"flux-system/helm-controller"}},
		{name: "flux helm impersonates", controller: "flux-system/helm-controller", group: "helm.toolkit.fluxcd.io", resource: "helmreleases", grantIn: "tenant",
			pods: hardened, want: inTenant},
		{name: "flux impersonates", controller: kustomize, group: fluxGroup, resource: "kustomizations", grantIn: "tenant",
			pods: hardened, want: inTenant},
		{name: "flux impersonates, separate value", controller: kustomize, group: fluxGroup, resource: "kustomizations", grantIn: "tenant",
			pods: []corev1.PodSpec{argsPod("--default-service-account", "default")}, want: inTenant},
		{name: "flux impersonates, flag in command", controller: kustomize, group: fluxGroup, resource: "kustomizations", grantIn: "tenant",
			pods: []corev1.PodSpec{{Containers: []corev1.Container{{Command: []string{"manager", "-default-service-account=default"}}}}}, want: inTenant},
		{name: "flux empty flag", controller: kustomize, group: fluxGroup, resource: "kustomizations", grantIn: "tenant",
			pods: []corev1.PodSpec{argsPod("--default-service-account=")}, want: []string{kustomize}},
		{name: "flux flag without a value", controller: kustomize, group: fluxGroup, resource: "kustomizations", grantIn: "tenant",
			pods: []corev1.PodSpec{argsPod("--default-service-account", "--log-level=info")}, want: []string{kustomize}},
		{name: "flux one shard without the flag", controller: kustomize, group: fluxGroup, resource: "kustomizations", grantIn: "tenant",
			pods: append([]corev1.PodSpec{argsPod("--log-level=info")}, hardened...), want: []string{kustomize}},
		{name: "flux impersonates, grant in flux-system", controller: kustomize, group: fluxGroup, resource: "kustomizations", grantIn: "flux-system",
			pods: hardened, want: []string{kustomize}},
		{name: "flux impersonates, cluster-wide grant", controller: kustomize, group: fluxGroup, resource: "kustomizations",
			pods: hardened, want: []string{kustomize}},

		// A Flux source leads on only through a Kustomization that already reads it.
		{name: "flux source in tenant", controller: kustomize, group: "source.toolkit.fluxcd.io", resource: "gitrepositories", verbs: []string{"create", "update", "patch"}, grantIn: "tenant"},
		{name: "flux source create only", controller: kustomize, group: "source.toolkit.fluxcd.io", resource: "gitrepositories", grantIn: "flux-system"},
		{name: "flux source patch in flux-system", controller: kustomize, group: "source.toolkit.fluxcd.io", resource: "ocirepositories", verbs: []string{"patch"}, grantIn: "flux-system",
			want: []string{kustomize}},
		{name: "flux source does not steer source-controller", controller: "flux-system/source-controller", group: "source.toolkit.fluxcd.io", resource: "gitrepositories", verbs: []string{"patch"}},

		// Argo CD and Velero act on objects in their own namespace.
		{name: "argo cd in tenant", controller: argoCD, group: "argoproj.io", resource: "applications", grantIn: "tenant"},
		{name: "argo cd in argocd", controller: argoCD, group: "argoproj.io", resource: "applications", grantIn: "argocd", want: []string{argoCD}},
		{name: "argo cd cluster-wide", controller: argoCD, group: "argoproj.io", resource: "applicationsets", want: []string{argoCD}},
		{name: "velero in tenant", controller: "velero/velero", group: "velero.io", resource: "restores", grantIn: "tenant"},
		{name: "velero in velero", controller: "velero/velero", group: "velero.io", resource: "restores", grantIn: "velero", want: []string{"velero/velero"}},

		// Argo Workflows and Tekton start a pod in the namespace of the object.
		{name: "workflow", controller: workflows, group: "argoproj.io", resource: "workflows", grantIn: "tenant", want: append([]string{sinkNodeEscape}, inTenant...)},
		{name: "pipeline run", controller: tekton, group: "tekton.dev", resource: "pipelineruns", grantIn: "tenant", want: append([]string{sinkNodeEscape}, inTenant...)},
		{name: "pipeline run, restricted namespace", controller: tekton, group: "tekton.dev", resource: "pipelineruns", grantIn: "tenant", restricted: true, want: inTenant},
		{name: "pipeline run, cluster-wide", controller: tekton, group: "tekton.dev", resource: "pipelineruns", restricted: true, want: append([]string{tekton, "tekton-pipelines/default"}, everywhere...)},

		// The result of these two is a Secret in the writer's own namespace.
		{name: "cert-manager", controller: "cert-manager/cert-manager", group: "cert-manager.io", resource: "certificates"},
		{name: "external-secrets", controller: "external-secrets/external-secrets", group: "external-secrets.io", resource: "externalsecrets"},

		// Prometheus reads the file, not the operator that configures it.
		{name: "service monitor, no server", controller: promOp, group: "monitoring.coreos.com", resource: "servicemonitors", grantIn: "tenant"},
		{name: "service monitor", controller: promOp, group: "monitoring.coreos.com", resource: "servicemonitors", grantIn: "tenant",
			servers: []corev1.Pod{prometheusPod(true, true), prometheusPod(true, true)}, want: []string{"monitoring/prometheus-k8s"}},
		{name: "service monitor, server without a token", controller: promOp, group: "monitoring.coreos.com", resource: "servicemonitors", grantIn: "tenant",
			servers: []corev1.Pod{prometheusPod(true, false)}},
		{name: "service monitor, server not managed", controller: promOp, group: "monitoring.coreos.com", resource: "servicemonitors", grantIn: "tenant",
			servers: []corev1.Pod{prometheusPod(false, true)}},

		// Kyverno: the version decides, and an unknown version keeps the route.
		{name: "cluster policy", controller: kyverno, group: "kyverno.io", resource: "clusterpolicies", want: []string{kyverno}},
		{name: "cluster policy, namespaced grant", controller: kyverno, group: "kyverno.io", resource: "clusterpolicies", grantIn: "tenant"},
		{name: "cluster policy, 1.19.2", controller: kyverno, group: "kyverno.io", resource: "clusterpolicies",
			pods: []corev1.PodSpec{imagePod("reg.kyverno.io/kyverno/background-controller:v1.19.2")}, want: []string{kyverno}},
		{name: "cluster policy, 1.20.0", controller: kyverno, group: "kyverno.io", resource: "clusterpolicies",
			pods: []corev1.PodSpec{imagePod("reg.kyverno.io/kyverno/background-controller:v1.20.0")}},
		{name: "policy, 1.9", controller: oldKyverno, group: "kyverno.io", resource: "policies", grantIn: "tenant",
			pods: []corev1.PodSpec{imagePod("ghcr.io/kyverno/kyverno:v1.9.5")}, want: []string{oldKyverno}},
		{name: "policy, 1.19.1", controller: kyverno, group: "kyverno.io", resource: "policies", grantIn: "tenant",
			pods: []corev1.PodSpec{imagePod("reg.kyverno.io/kyverno/background-controller:v1.19.1")}, want: []string{kyverno}},
		{name: "policy, 1.19.2", controller: kyverno, group: "kyverno.io", resource: "policies", grantIn: "tenant",
			pods: []corev1.PodSpec{imagePod("reg.kyverno.io/kyverno/background-controller:v1.19.2")}},
		{name: "policy, 1.19.2 with a digest", controller: kyverno, group: "kyverno.io", resource: "policies", grantIn: "tenant",
			pods: []corev1.PodSpec{imagePod("reg.kyverno.io/kyverno/background-controller:v1.19.2@sha256:abc")}},
		{name: "policy, digest only", controller: kyverno, group: "kyverno.io", resource: "policies", grantIn: "tenant",
			pods: []corev1.PodSpec{imagePod("localhost:5000/kyverno/background-controller@sha256:abc")}, want: []string{kyverno}},
		{name: "policy, renamed image", controller: kyverno, group: "kyverno.io", resource: "policies", grantIn: "tenant",
			pods: []corev1.PodSpec{imagePod("registry.example.com/mirror/policy-engine:v1.19.2")}, want: []string{kyverno}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var got []string
			for _, edge := range deputyEdges(BuildGraph(tc.snapshot())) {
				got = append(got, strings.TrimPrefix(edge.To, "subject:ServiceAccount/"))
			}
			slices.Sort(got)
			want := slices.Sorted(slices.Values(tc.want))
			if !slices.Equal(got, want) {
				t.Errorf("bridge ends at %v, want %v", got, want)
			}
		})
	}
}

// TestConfusedDeputyFootholds pins what the writer holds at the far end. A pod that the
// controller starts carries a token, so a cloud identity exchange can follow it. An
// impersonated identity carries none.
func TestConfusedDeputyFootholds(t *testing.T) {
	t.Parallel()

	newPod := models.FootholdIdentity | models.FootholdToken | models.FootholdNewPod
	cases := []struct {
		deputyCase
		to         string
		grants     models.Foothold
		difficulty string
	}{
		{deputyCase{name: "impersonation", controller: "flux-system/kustomize-controller", group: "kustomize.toolkit.fluxcd.io", resource: "kustomizations", grantIn: "tenant",
			pods: []corev1.PodSpec{argsPod("--default-service-account=default")}},
			"subject:ServiceAccount/tenant/builder", models.FootholdIdentity, difficultyEasy},
		{deputyCase{name: "new pod", controller: "tekton-pipelines/tekton-pipelines-controller", group: "tekton.dev", resource: "pipelineruns", grantIn: "tenant"},
			"subject:ServiceAccount/tenant/builder", newPod, difficultyModerate},
		{deputyCase{name: "privileged pod", controller: "tekton-pipelines/tekton-pipelines-controller", group: "tekton.dev", resource: "pipelineruns", grantIn: "tenant"},
			sinkNodeEscape, models.FootholdIdentity | models.FootholdNodeOfChoice, difficultyModerate},
		{deputyCase{name: "stolen token", controller: "monitoring/prometheus-operator", group: "monitoring.coreos.com", resource: "servicemonitors", grantIn: "tenant",
			servers: []corev1.Pod{prometheusPod(true, true)}},
			"subject:ServiceAccount/monitoring/prometheus-k8s", models.FootholdIdentity | models.FootholdToken, difficultyModerate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for _, edge := range deputyEdges(BuildGraph(tc.snapshot())) {
				if edge.To != tc.to {
					continue
				}
				if edgeGrants(edge) != tc.grants || edge.Difficulty != tc.difficulty {
					t.Errorf("grants %b (%s), want %b (%s)", edgeGrants(edge), edge.Difficulty, tc.grants, tc.difficulty)
				}
				return
			}
			t.Fatalf("no bridge to %s", tc.to)
		})
	}
}

// TestConfusedDeputyNamespacePodChain checks the narrower effect from end to end. A
// Tekton controller that is cluster-admin does not make a PipelineRun writer
// cluster-admin. A ServiceAccount in the writer's namespace that is, does, once for
// each binding that grants the write.
func TestConfusedDeputyNamespacePodChain(t *testing.T) {
	t.Parallel()

	snapshot := deputyCase{controller: "tekton-pipelines/tekton-pipelines-controller", group: "tekton.dev", resource: "pipelineruns", grantIn: "tenant", restricted: true}.snapshot()
	reaches := func() *models.EscalationPath {
		for _, path := range FindPaths(BuildGraph(snapshot), 5) {
			if path.Source.Name == "dev" && path.Target == models.TargetClusterAdmin {
				return &path
			}
		}
		return nil
	}
	if path := reaches(); path != nil {
		t.Fatalf("a PipelineRun writer got the power of the controller: %+v", path)
	}

	snapshot.Resources.ClusterRoleBindings = append(snapshot.Resources.ClusterRoleBindings, rbacv1.ClusterRoleBinding{
		ObjectMeta: objectMeta("builder-admin", ""),
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "builder", Namespace: "tenant"}},
	})
	second := snapshot.Resources.RoleBindings[0]
	second.ObjectMeta = objectMeta("writer-2", "tenant")
	snapshot.Resources.RoleBindings = append(snapshot.Resources.RoleBindings, second)

	path := reaches()
	if path == nil {
		t.Fatal("want dev -> builder -> cluster_admin")
	}
	if path.Hops[0].Action != "operator_reconcile" || path.Hops[0].ToSubject.Name != "builder" {
		t.Errorf("first hop = %+v, want operator_reconcile to builder", path.Hops[0])
	}
	if len(path.AlternateHops) == 0 {
		t.Error("the second binding still starts the pod, so the path needs an alternate")
	}
}
