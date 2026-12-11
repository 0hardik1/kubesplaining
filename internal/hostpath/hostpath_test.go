package hostpath

import "testing"

func TestCanonical(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"":                                    "",
		"/":                                   "/",
		"//":                                  "/",
		"/.":                                  "/",
		"/./":                                 "/",
		"/etc/":                               "/etc",
		"//etc//kubernetes/":                  "/etc/kubernetes",
		"/var/run":                            "/run",
		"/var/run/":                           "/run",
		"/var/run/docker.sock":                "/run/docker.sock",
		"/var/run//docker.sock":               "/run/docker.sock",
		"/var/./run/docker.sock":              "/run/docker.sock",
		"/var/run/../run/docker.sock":         "/run/docker.sock",
		"/run/containerd/containerd.sock":     "/run/containerd/containerd.sock",
		"/var/run/containerd/containerd.sock": "/run/containerd/containerd.sock",
		"/var/runner":                         "/var/runner",
		"/srv/var/run/x":                      "/srv/var/run/x",
		"/var/log/":                           "/var/log",
		"data/dir/":                           "data/dir",
	}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			t.Parallel()
			if got := Canonical(in); got != want {
				t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
			}
		})
	}
}

func TestUnder(t *testing.T) {
	t.Parallel()

	cases := []struct {
		p, dir string
		want   bool
	}{
		{"/etc", "/etc", true},
		{"/etc/", "/etc", true},
		{"/etc/kubernetes", "/etc", true},
		{"//etc//kubernetes", "/etc", true},
		{"/etcetera", "/etc", false},
		{"/var/run/docker.sock", "/run", true},
		{"/run/docker.sock", "/var/run", true},
		{"/var/lib/./kubelet/pods", "/var/lib/kubelet", true},
		{"/var/lib/kubeletx", "/var/lib/kubelet", false},
		{"/anything", "/", true},
		{"//", "/", true},
		{"relative/x", "/", false},
		{"", "/etc", false},
		{"/etc", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.p+" in "+tc.dir, func(t *testing.T) {
			t.Parallel()
			if got := Under(tc.p, tc.dir); got != tc.want {
				t.Errorf("Under(%q, %q) = %v, want %v", tc.p, tc.dir, got, tc.want)
			}
		})
	}
}
