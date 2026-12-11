package hostpath

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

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

func TestSpellingPatternMatchesCanonicalSpellings(t *testing.T) {
	t.Parallel()

	cases := []struct {
		canonical string
		match     []string
		noMatch   []string
	}{
		{
			canonical: "/",
			match:     []string{"/", "//", "/.", "/./", "/./.", "///./"},
			noMatch:   []string{"", ".", "/x", "/..", "/.x", "x/"},
		},
		{
			canonical: "/run/docker.sock",
			match: []string{
				"/run/docker.sock", "/var/run/docker.sock", "/var/run//docker.sock",
				"/var/./run/docker.sock", "//var//run//docker.sock//", "/./run/./docker.sock/.",
				"/var/run/docker.sock/", "/run/docker.sock/./",
			},
			noMatch: []string{
				"/run/docker.sock.bak", "/run/dockerXsock", "/var/run/docker", "/srv/var/run/docker.sock",
				"/var/runner/docker.sock", "/run", "/var/run", "run/docker.sock",
				"/var/run/../run/docker.sock", "/run/docker.sock/..", "/var/log/docker.sock",
			},
		},
		{
			canonical: "/run/containerd/containerd.sock",
			match: []string{
				"/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock",
				"/var/run/containerd//containerd.sock", "/run/./containerd/containerd.sock/",
			},
			noMatch: []string{"/run/containerd", "/run/containerd/containerd.sock2", "/run/containerd/containerd/sock"},
		},
		{
			canonical: "/var/log",
			match:     []string{"/var/log", "/var/log/", "//var/log", "/var//log/", "/var/./log/.", "/./var/log"},
			noMatch:   []string{"/var/logs", "/var/log/pods", "/var", "/run/log", "/var/run/log", "/var/log/.."},
		},
	}
	for _, tc := range cases {
		re := regexp.MustCompile(SpellingPattern(tc.canonical))
		for _, p := range tc.match {
			if !re.MatchString(p) {
				t.Errorf("SpellingPattern(%q) does not match %q", tc.canonical, p)
			}
		}
		for _, p := range tc.noMatch {
			if re.MatchString(p) {
				t.Errorf("SpellingPattern(%q) matches %q", tc.canonical, p)
			}
		}
	}
}

// TestSpellingPatternAgreesWithCanonical checks the pattern against Canonical
// itself: for many generated spellings without "..", the pattern for c
// matches p exactly when Canonical(p) == c. This is the property the Kyverno
// policies rely on to block what the podsec analyzer flags.
func TestSpellingPatternAgreesWithCanonical(t *testing.T) {
	t.Parallel()

	canonicals := []string{"/", "/run/docker.sock", "/run/containerd/containerd.sock", "/var/log", "/etc/kubernetes"}
	patterns := make(map[string]*regexp.Regexp, len(canonicals))
	for _, c := range canonicals {
		patterns[c] = regexp.MustCompile(SpellingPattern(c))
	}

	// Spellings are built from these bases (the canonical paths, their
	// /var/run forms and near misses) with random noise: repeated slashes,
	// "." segments, a trailing slash or "/.", and now and then one segment
	// swapped for a look-alike.
	bases := [][]string{
		{}, {"run", "docker.sock"}, {"var", "run", "docker.sock"}, {"run", "containerd", "containerd.sock"},
		{"var", "run", "containerd", "containerd.sock"}, {"var", "log"}, {"etc", "kubernetes"},
		{"run"}, {"var", "run"}, {"var"}, {"srv", "var", "run", "docker.sock"}, {"var", "log", "pods"},
	}
	lookalikes := []string{"...", ".x", "logs", "runner", "docker.sock.bak", "var.run", "containerd.sock2", "Var"}
	rng := rand.New(rand.NewPCG(1, 2))
	matched := make(map[string]int, len(canonicals))
	for range 50000 {
		base := bases[rng.IntN(len(bases))]
		segs := make([]string, 0, 2*len(base)+2)
		for _, seg := range base {
			for rng.IntN(4) == 0 {
				segs = append(segs, ".")
			}
			if rng.IntN(20) == 0 {
				seg = lookalikes[rng.IntN(len(lookalikes))]
			}
			segs = append(segs, seg)
		}
		var b strings.Builder
		for _, seg := range segs {
			b.WriteString(strings.Repeat("/", 1+rng.IntN(3)/2))
			b.WriteString(seg)
		}
		switch rng.IntN(5) {
		case 0:
			b.WriteString("/")
		case 1:
			b.WriteString("/.")
		case 2:
			b.WriteString("//./")
		}
		p := b.String()
		if p == "" {
			p = "/"
		}
		for c, re := range patterns {
			got, want := re.MatchString(p), Canonical(p) == c
			if got != want {
				t.Fatalf("pattern for %q on %q = %v, but Canonical(%q) = %q", c, p, got, p, Canonical(p))
			}
			if got {
				matched[c]++
			}
		}
	}
	// Guard the generator itself: every canonical path must have been hit.
	for _, c := range canonicals {
		if matched[c] < 100 {
			t.Errorf("only %d generated spellings of %q; the generator no longer exercises it", matched[c], c)
		}
	}
}

func TestSpellingPatternRejectsNonCanonicalInput(t *testing.T) {
	t.Parallel()

	for _, in := range []string{"", "relative", "/var/run/docker.sock", "/var/log/", "/a b", "/a*b"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("SpellingPattern(%q) did not panic", in)
				}
			}()
			_ = SpellingPattern(in)
		}()
	}
}
