package podsec

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/manifest"
	"github.com/0hardik1/kubesplaining/internal/models"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const cgroupRule = "KUBE-PODSEC-CGROUP-001"

func cgroupMode(mode corev1.CgroupMountMode) func(*corev1.SecurityContext) {
	return func(sc *corev1.SecurityContext) {
		sc.CgroupOptions = &corev1.CgroupOptions{MountMode: &mode}
	}
}

func findRule(findings []models.Finding, ruleID string) []models.Finding {
	var out []models.Finding
	for _, f := range findings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

// TestPodSecCgroupModes follows the Pod Security Standards Restricted check
// for KEP-5474: unset or ReadOnly passes, anything else is reported.
func TestPodSecCgroupModes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*corev1.SecurityContext)
		want   bool
	}{
		{"read-write", cgroupMode(corev1.CgroupMountModeReadWrite), true},
		{"read-only", cgroupMode(corev1.CgroupMountModeReadOnly), false},
		{"unrecognized value", cgroupMode(corev1.CgroupMountMode("Shared")), true},
		{"field unset", nil, false},
		{"empty cgroupOptions", func(sc *corev1.SecurityContext) { sc.CgroupOptions = &corev1.CgroupOptions{} }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			findings, err := New().Analyze(context.Background(), safeBaseSnapshot("cg", "apps", tc.mutate))
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			got := len(findRule(findings, cgroupRule)) > 0
			if got != tc.want {
				t.Fatalf("%s present = %v, want %v", cgroupRule, got, tc.want)
			}
		})
	}
}

func TestPodSecCgroupFindingShape(t *testing.T) {
	t.Parallel()

	findings, err := New().Analyze(context.Background(), safeBaseSnapshot("dind", "ci", cgroupMode(corev1.CgroupMountModeReadWrite)))
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	got := findRule(findings, cgroupRule)
	if len(got) != 1 {
		t.Fatalf("want 1 %s finding, got %d", cgroupRule, len(got))
	}
	f := got[0]
	if f.Severity != models.SeverityMedium {
		t.Errorf("severity = %s, want MEDIUM", f.Severity)
	}
	if f.Score != 6.0 {
		t.Errorf("score = %v, want 6.0", f.Score)
	}
	if f.ID != cgroupRule+":Deployment:ci:dind:app" {
		t.Errorf("ID = %q, want one finding per container", f.ID)
	}
	hasCheck := false
	for _, tag := range f.Tags {
		if tag == "check:cgroupOptions" {
			hasCheck = true
		}
	}
	if !hasCheck {
		t.Errorf("tags = %v, want check:cgroupOptions so PSA restricted can mitigate it", f.Tags)
	}
	var evidence map[string]any
	if err := json.Unmarshal(f.Evidence, &evidence); err != nil {
		t.Fatalf("evidence: %v", err)
	}
	if evidence["container"] != "app" || evidence["cgroupMountMode"] != "ReadWrite" {
		t.Errorf("evidence = %v, want container=app cgroupMountMode=ReadWrite", evidence)
	}
	if f.RemediationHint == nil {
		t.Errorf("want a remediation hint (kubectl patch removing cgroupOptions)")
	}
}

// TestPodSecCgroupInitContainer checks that init containers are covered, since
// the PSA check covers them too.
func TestPodSecCgroupInitContainer(t *testing.T) {
	t.Parallel()

	snapshot := safeBaseSnapshot("init", "apps", nil)
	mode := corev1.CgroupMountModeReadWrite
	spec := &snapshot.Resources.Deployments[0].Spec.Template.Spec
	sc := spec.Containers[0].SecurityContext.DeepCopy()
	sc.CgroupOptions = &corev1.CgroupOptions{MountMode: &mode}
	spec.InitContainers = []corev1.Container{{Name: "setup", Image: "busybox@sha256:deadbeef", SecurityContext: sc}}

	findings, err := New().Analyze(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	got := findRule(findings, cgroupRule)
	if len(got) != 1 || got[0].ID != cgroupRule+":Deployment:apps:init:setup" {
		t.Fatalf("want one finding for init container setup, got %+v", got)
	}
}

// TestPodSecCgroupSkippedWhenPrivileged: a privileged container's cgroup
// filesystem is writable anyway, and KUBE-ESCAPE-001 reports it at CRITICAL.
func TestPodSecCgroupSkippedWhenPrivileged(t *testing.T) {
	t.Parallel()

	privileged := true
	snapshot := safeBaseSnapshot("priv", "apps", func(sc *corev1.SecurityContext) {
		cgroupMode(corev1.CgroupMountModeReadWrite)(sc)
		sc.Privileged = &privileged
	})
	findings, err := New().Analyze(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	assertRuleAbsent(t, findings, cgroupRule)
	assertRulePresent(t, findings, "KUBE-ESCAPE-001")
}

// TestPodSecCgroupNotABaselineViolation: Baseline admits writable cgroups, so
// a namespace without an enforce label must not get KUBE-PSA-LABELS-001 for
// this field alone.
func TestPodSecCgroupNotABaselineViolation(t *testing.T) {
	t.Parallel()

	snapshot := safeBaseSnapshot("cg", "apps", cgroupMode(corev1.CgroupMountModeReadWrite))
	snapshot.Resources.Namespaces = []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "apps"}}}
	findings, err := New().Analyze(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	assertRulePresent(t, findings, cgroupRule)
	assertRuleAbsent(t, findings, "KUBE-PSA-LABELS-001")
}

// TestPodSecCgroupSurvivesManifestAndSnapshotJSON guards the reason the k8s.io
// libraries had to move: with k8s.io/api older than 1.38 the decoder drops
// cgroupOptions silently and the rule can never fire. This loads a YAML
// manifest, round-trips the snapshot through JSON (how saved snapshots are
// read back), and expects the finding.
func TestPodSecCgroupSurvivesManifestAndSnapshotJSON(t *testing.T) {
	t.Parallel()

	const doc = `apiVersion: v1
kind: Pod
metadata:
  name: ray-worker
  namespace: ml
spec:
  containers:
  - name: worker
    image: rayproject/ray@sha256:deadbeef
    securityContext:
      cgroupOptions:
        mountMode: ReadWrite
`
	path := filepath.Join(t.TempDir(), "pod.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := manifest.LoadSnapshot(path, "")
	if err != nil {
		t.Fatalf("LoadSnapshot() error = %v", err)
	}
	raw, err := json.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot models.Snapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}

	findings, err := New().Analyze(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	got := findRule(findings, cgroupRule)
	if len(got) != 1 || got[0].ID != cgroupRule+":Pod:ml:ray-worker:worker" {
		t.Fatalf("want one finding for Pod ml/ray-worker container worker, got %+v", got)
	}
}
