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

// SpellingPattern returns an RE2 regular expression, anchored at both ends,
// that matches every absolute spelling of the node path canonical that
// Canonical turns into canonical and that contains no ".." segment. It is
// for admission policies (the generated Kyverno policies use it with
// regex_match), which cannot call Canonical and must match the raw string the
// manifest carries.
//
// A spelling may repeat slashes, add "." segments anywhere, and end in "/" or
// "/.". A canonical path under /run also matches its /var/run spelling.
// ".." segments are left out on purpose: the API server rejects a hostPath
// that has one before validating admission webhooks run, and a regular
// expression cannot resolve them.
//
// The pattern uses "[.]" for a literal dot and no backslash, so it can sit in
// a double-quoted YAML string and a JMESPath raw string literal unescaped.
// canonical must already be canonical, absolute, and made only of letters,
// digits, ".", "_" and "-"; otherwise SpellingPattern panics, because the
// callers pass fixed rule paths and a bad one is a programming error.
func SpellingPattern(canonical string) string {
	if canonical == "" || canonical[0] != '/' || Canonical(canonical) != canonical {
		panic("hostpath.SpellingPattern: not a canonical absolute path: " + canonical)
	}
	// sep matches what may stand where the canonical path has one "/": one
	// or more slashes, with "." segments among them.
	const sep = `(/[.]?)*/`
	if canonical == "/" {
		return `^(/[.]?)+$`
	}
	var b strings.Builder
	b.WriteString("^")
	for i, seg := range strings.Split(canonical[1:], "/") {
		b.WriteString(sep)
		if i == 0 && seg == "run" {
			// /var/run is a symlink to /run; see Canonical.
			b.WriteString("(var" + sep + ")?")
		}
		for _, r := range seg {
			switch {
			case r == '.':
				b.WriteString("[.]")
			case r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
				b.WriteRune(r)
			default:
				panic("hostpath.SpellingPattern: unsupported character in " + canonical)
			}
		}
	}
	b.WriteString(`(/[.]?)*$`)
	return b.String()
}
