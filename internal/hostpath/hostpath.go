// Package hostpath puts a Kubernetes hostPath value into one canonical
// spelling, so that rules which look for a sensitive node path match it
// however the manifest writes it.
//
// The kubelet passes a hostPath to the container runtime as written, and the
// kernel resolves it, so "/var/run//docker.sock", "/var/./run/docker.sock",
// "/var/log/" and "/run/docker.sock" all mount the same thing as their usual
// spellings. A rule that compares the raw string sees a different, harmless
// looking path and either downgrades the finding or misses it.
package hostpath

import (
	"path"
	"strings"
)

// Canonical returns the form of p that rules should compare against:
//
//   - path.Clean removes repeated slashes, "." segments, a trailing slash and
//     lexical ".." segments. The API server already rejects ".." in a hostPath
//     (validatePathNoBacksteps), so ".." only reaches here from manifests that
//     were never admitted; cleaning them is still the right reading.
//   - "/var/run" and anything under it is rewritten to "/run". /var/run is a
//     symlink to /run on every node OS in common use (Amazon Linux 2 and 2023,
//     Bottlerocket, Ubuntu, Container-Optimized OS, Flatcar), so a rule list
//     only has to name the /run spelling.
//
// An empty p stays empty. A relative p is cleaned but otherwise left alone.
func Canonical(p string) string {
	if p == "" {
		return ""
	}
	c := path.Clean(p)
	if c == "/var/run" {
		return "/run"
	}
	if rest, ok := strings.CutPrefix(c, "/var/run/"); ok {
		return "/run/" + rest
	}
	return c
}

// Under reports whether p is dir or lies inside dir, after both are put in
// canonical form. It compares whole path segments, so "/etcetera" is not
// under "/etc". Every absolute path is under "/".
func Under(p, dir string) bool {
	p, dir = Canonical(p), Canonical(dir)
	if p == "" || dir == "" {
		return false
	}
	if p == dir || dir == "/" && strings.HasPrefix(p, "/") {
		return true
	}
	return strings.HasPrefix(p, dir+"/")
}
