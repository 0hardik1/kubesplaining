package privesc

import "testing"

// TestIsSensitiveHostPathIgnoresSpelling checks that the attack graph treats a
// sensitive hostPath as a pod escape however the path is written. "//", "/./",
// a trailing slash on a directory, and /var/run versus /run (a symlink on
// every current node OS) all mount the same file on the node.
func TestIsSensitiveHostPathIgnoresSpelling(t *testing.T) {
	t.Parallel()

	cases := []struct {
		path string
		want bool
	}{
		// Canonical spellings, unchanged behavior.
		{"/", true},
		{"/etc", true},
		{"/var/run/docker.sock", true},
		{"/var/run/containerd/containerd.sock", true},
		{"/var/run/crio/crio.sock", true},
		{"/var/lib/kubelet", true},
		{"/var/log", true},

		// The same mounts written another way.
		{"//", true},
		{"/.", true},
		{"/etc/", true},
		{"//etc", true},
		{"/etc/./kubernetes/", true},
		{"/var/run//docker.sock", true},
		{"/var/./run/docker.sock", true},
		{"/run/docker.sock", true},
		{"/run/containerd/containerd.sock", true},
		{"/run/crio/crio.sock", true},
		{"/var/lib/kubelet/", true},
		{"/var//lib/kubelet", true},
		{"/var/log/", true},
		{"/var/run/../run/docker.sock", true},

		// Lookalikes stay out.
		{"/etcetera", false},
		{"/var/logs", false},
		{"/var/run/docker.sockets", false},
		{"/srv/run/docker.sock", false},
		{"/data", false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			if got := isSensitiveHostPath(tc.path); got != tc.want {
				t.Errorf("isSensitiveHostPath(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}
