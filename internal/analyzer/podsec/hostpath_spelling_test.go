package podsec

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/models"
	"github.com/0hardik1/kubesplaining/internal/remediation"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// hostPathSpellingCases are hostPath spellings and the rule each must get.
var hostPathSpellingCases = []struct {
	path string
	rule string
}{
	// Canonical spellings, unchanged behavior.
	{"/", "KUBE-ESCAPE-006"},
	{"/var/run/docker.sock", "KUBE-ESCAPE-005"},
	{"/var/run/containerd/containerd.sock", "KUBE-CONTAINERD-SOCKET-001"},
	{"/var/log", "KUBE-ESCAPE-008"},

	// Root written another way.
	{"//", "KUBE-ESCAPE-006"},
	{"/.", "KUBE-ESCAPE-006"},
	{"/./", "KUBE-ESCAPE-006"},

	// Docker socket written another way.
	{"/var/run//docker.sock", "KUBE-ESCAPE-005"},
	{"//var/run/docker.sock", "KUBE-ESCAPE-005"},
	{"/var/./run/docker.sock", "KUBE-ESCAPE-005"},
	{"/var/run/./docker.sock", "KUBE-ESCAPE-005"},
	{"/run/docker.sock", "KUBE-ESCAPE-005"},
	{"/var/run/../run/docker.sock", "KUBE-ESCAPE-005"},

	// containerd socket written another way, including the /run alias
	// the finding text already names.
	{"/run/containerd/containerd.sock", "KUBE-CONTAINERD-SOCKET-001"},
	{"/var/run/containerd//containerd.sock", "KUBE-CONTAINERD-SOCKET-001"},
	{"/run/./containerd/containerd.sock", "KUBE-CONTAINERD-SOCKET-001"},

	// /var/log written another way.
	{"/var/log/", "KUBE-ESCAPE-008"},
	{"/var//log", "KUBE-ESCAPE-008"},
	{"/var/./log/", "KUBE-ESCAPE-008"},

	// Paths that only look similar stay generic.
	{"/var/logs", "KUBE-HOSTPATH-001"},
	{"/var/run/docker.sockets", "KUBE-HOSTPATH-001"},
	{"/srv/run/docker.sock", "KUBE-HOSTPATH-001"},
	{"/data", "KUBE-HOSTPATH-001"},
}

// TestHostPathRuleIgnoresPathSpelling checks that the PodSpec hostPath rules
// pick the same rule however the path is written. The kubelet hands the path
// to the runtime as is, and the kernel resolves "//", "/./", a trailing slash
// on a directory, and /var/run (a symlink to /run on every current node OS) to
// the same file, so each spelling below mounts the same thing as its canonical
// form. The API server rejects ".." in a hostPath (validatePathNoBacksteps),
// so those cases only matter for manifests scanned before admission.
func TestHostPathRuleIgnoresPathSpelling(t *testing.T) {
	t.Parallel()

	for _, tc := range hostPathSpellingCases {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()

			snapshot := models.Snapshot{
				Resources: models.SnapshotResources{
					Pods: []corev1.Pod{{
						ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "app"},
						Spec: corev1.PodSpec{
							ServiceAccountName: "app",
							Containers:         []corev1.Container{{Name: "c", Image: "nginx@sha256:abc"}},
							Volumes: []corev1.Volume{{
								Name:         "host",
								VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: tc.path}},
							}},
						},
					}},
				},
			}

			findings, err := New().Analyze(context.Background(), snapshot)
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}

			var got []string
			for _, f := range findings {
				switch f.RuleID {
				case "KUBE-ESCAPE-005", "KUBE-ESCAPE-006", "KUBE-ESCAPE-008",
					"KUBE-CONTAINERD-SOCKET-001", "KUBE-HOSTPATH-001":
					got = append(got, f.RuleID)
					var ev struct {
						Path string `json:"path"`
					}
					if err := json.Unmarshal(f.Evidence, &ev); err != nil {
						t.Fatalf("evidence: %v", err)
					}
					if ev.Path != tc.path {
						t.Errorf("evidence path = %q, want the path as written (%q)", ev.Path, tc.path)
					}
				}
			}
			if len(got) != 1 || got[0] != tc.rule {
				t.Errorf("hostPath %q: hostPath rules = %v, want [%s]", tc.path, got, tc.rule)
			}
		})
	}
}

// TestIsSensitivePVHostPathIgnoresSpelling is the PV-side twin of the test
// above: a PV whose hostPath names a sensitive directory another way must
// still count as sensitive.
func TestIsSensitivePVHostPathIgnoresSpelling(t *testing.T) {
	t.Parallel()

	cases := []struct {
		path string
		want bool
	}{
		{"//", true},
		{"/.", true},
		{"//etc", true},
		{"/etc//kubernetes", true},
		{"/./etc", true},
		{"/var//lib/kubelet", true},
		{"/var/lib/./kubelet/pods", true},
		{"/var/run//docker.sock", true},
		{"/run/docker.sock", true},
		{"/var/run/containerd/./containerd.sock", true},
		{"/var/log/../log", true},
		{"/var//lib", false},
		{"/srv//app/", false},
		{"/var/lib/../lib", false},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			if got := isSensitivePVHostPath(tc.path); got != tc.want {
				t.Errorf("isSensitivePVHostPath(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

// TestKyvernoPolicyBlocksEveryFlaggedSpelling ties detection to the
// generated Kyverno policies: for each spelling the analyzer flags with a
// targeted rule, the policy that rule's finding offers must match the path as
// written, and no targeted policy may match a path the analyzer leaves to the
// generic KUBE-HOSTPATH-001. The policies match with CEL's matches(), so the
// test reads the pattern out of the policy text and runs it with Go's RE2,
// the engine CEL's matches() uses.
func TestKyvernoPolicyBlocksEveryFlaggedSpelling(t *testing.T) {
	t.Parallel()

	targeted := []string{"KUBE-ESCAPE-005", "KUBE-ESCAPE-006", "KUBE-ESCAPE-008", "KUBE-CONTAINERD-SOCKET-001"}
	patterns := make(map[string]*regexp.Regexp, len(targeted))
	for _, ruleID := range targeted {
		m := kyvernoRegexMatch.FindStringSubmatch(remediation.ForKyverno(ruleID, models.Finding{RuleID: ruleID}))
		if m == nil {
			t.Fatalf("Kyverno policy for %s has no matches() call", ruleID)
		}
		patterns[ruleID] = regexp.MustCompile(m[1])
	}

	for _, tc := range hostPathSpellingCases {
		if strings.Contains(tc.path, "..") {
			// The API server rejects ".." in a hostPath before validating
			// webhooks run; the policies leave such paths alone.
			continue
		}
		for ruleID, re := range patterns {
			if got, want := re.MatchString(tc.path), ruleID == tc.rule; got != want {
				t.Errorf("hostPath %q: Kyverno policy for %s matches = %v, want %v (analyzer rule %s)", tc.path, ruleID, got, want, tc.rule)
			}
		}
	}
}

var kyvernoRegexMatch = regexp.MustCompile(`hostPath\.path\.matches\('([^']+)'`)
