package remediation

import (
	"regexp"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/hostpath"
	"github.com/0hardik1/kubesplaining/internal/models"
)

// coveredRules is the canonical list of rule IDs the Kyverno generator is expected to
// know about. If you add a new entry to kyvernoPolicyByRuleID, add it here too; the
// TestForKyvernoCoverage test below uses this list to assert there is no drift between
// the documented coverage (slot #18 plan + CLAUDE.md) and the actual map.
var coveredRules = []string{
	// podsec: privileged / host namespaces
	"KUBE-ESCAPE-001",
	"KUBE-ESCAPE-002",
	"KUBE-ESCAPE-003",
	"KUBE-ESCAPE-004",
	// podsec: hostPath family
	"KUBE-HOSTPATH-001",
	"KUBE-ESCAPE-005",
	"KUBE-ESCAPE-006",
	"KUBE-ESCAPE-008",
	"KUBE-CONTAINERD-SOCKET-001",
	// podsec: SecurityContext hardening
	"KUBE-PODSEC-APE-001",
	"KUBE-PODSEC-ROOT-001",
	"KUBE-PODSEC-READONLY-001",
	"KUBE-PODSEC-SECCOMP-001",
	"KUBE-PODSEC-PROCMOUNT-001",
	// podsec: image
	"KUBE-IMAGE-LATEST-001",
	// rbac
	"KUBE-RBAC-OVERBROAD-001",
}

func TestForKyvernoCoverage(t *testing.T) {
	t.Parallel()

	for _, ruleID := range coveredRules {
		policy := ForKyverno(ruleID, models.Finding{RuleID: ruleID})
		if policy == "" {
			t.Errorf("ForKyverno(%q) returned empty string; expected a ValidatingPolicy", ruleID)
		}
	}

	// And the reverse: every entry in the map should be in coveredRules. Catches the
	// case where someone adds a policy without updating documentation.
	covered := make(map[string]struct{}, len(coveredRules))
	for _, ruleID := range coveredRules {
		covered[ruleID] = struct{}{}
	}
	for ruleID := range kyvernoPolicyByRuleID {
		if _, ok := covered[ruleID]; !ok {
			t.Errorf("kyvernoPolicyByRuleID has entry %q not listed in coveredRules", ruleID)
		}
	}
}

func TestForKyvernoUnknownRule(t *testing.T) {
	t.Parallel()

	got := ForKyverno("KUBE-PRIVESC-PATH-CLUSTER-ADMIN", models.Finding{RuleID: "KUBE-PRIVESC-PATH-CLUSTER-ADMIN"})
	if got != "" {
		t.Errorf("ForKyverno for an unmapped rule should return \"\", got %q", got)
	}

	got = ForKyverno("", models.Finding{})
	if got != "" {
		t.Errorf("ForKyverno for empty rule ID should return \"\", got %q", got)
	}
}

// TestKyvernoPoliciesParse asserts every policy in kyvernoPolicyByRuleID is a
// well-formed ValidatingPolicy. TestAllKyvernoPoliciesAreValidatingPolicies
// covers the policies the other generators emit too.
func TestKyvernoPoliciesParse(t *testing.T) {
	t.Parallel()

	for _, ruleID := range coveredRules {
		ruleID := ruleID
		t.Run(ruleID, func(t *testing.T) {
			t.Parallel()
			raw := ForKyverno(ruleID, models.Finding{RuleID: ruleID})
			if raw == "" {
				t.Fatalf("no policy for %s", ruleID)
			}
			checkValidatingPolicy(t, ruleID, raw)
		})
	}
}

// TestKyvernoPolicyAnnotatesRuleID — every policy's description should mention the
// originating rule ID so a Kyverno admin who finds the policy in their cluster can
// trace it back to a kubesplaining finding without grepping our source.
func TestKyvernoPolicyAnnotatesRuleID(t *testing.T) {
	t.Parallel()

	for _, ruleID := range coveredRules {
		raw := ForKyverno(ruleID, models.Finding{RuleID: ruleID})
		if !strings.Contains(raw, ruleID) {
			t.Errorf("policy for %s does not mention the rule ID in its annotations / description", ruleID)
		}
	}
}

// TestKyvernoExcludesSystemNamespaces — every pod-targeting policy must exclude
// kube-system (and friends), otherwise applying the policy bricks the cluster's
// own control plane components that legitimately use hostNetwork / hostPath etc.
func TestKyvernoExcludesSystemNamespaces(t *testing.T) {
	t.Parallel()

	for _, ruleID := range coveredRules {
		if ruleID == "KUBE-RBAC-OVERBROAD-001" {
			continue // targets bindings, not Pods
		}
		policy := parseValidatingPolicy(t, ruleID, ForKyverno(ruleID, models.Finding{RuleID: ruleID}))
		sel := policy.Spec.MatchConstraints.NamespaceSelector
		if sel == nil || len(sel.MatchExpressions) != 1 {
			t.Errorf("%s: want one namespaceSelector expression, got %+v", ruleID, sel)
			continue
		}
		expr := sel.MatchExpressions[0]
		want := []string{"kube-system", "kube-public", "kube-node-lease", "kyverno"}
		if expr.Key != "kubernetes.io/metadata.name" || expr.Operator != "NotIn" || strings.Join(expr.Values, ",") != strings.Join(want, ",") {
			t.Errorf("%s: namespaceSelector = %+v, want kubernetes.io/metadata.name NotIn %v", ruleID, expr, want)
		}
	}
}

// TestKyvernoHostPathPoliciesMatchSpellings checks the four targeted hostPath
// policies end to end on their text: each carries the spelling pattern for
// its rule's path, the pattern catches odd spellings of that path, and it
// leaves look-alike paths alone. Detection and policy are tied together in
// podsec's TestKyvernoPolicyBlocksEveryFlaggedSpelling.
func TestKyvernoHostPathPoliciesMatchSpellings(t *testing.T) {
	t.Parallel()

	cases := []struct {
		ruleID    string
		canonical string
		match     []string
		noMatch   []string
	}{
		{"KUBE-ESCAPE-006", "/", []string{"/", "//", "/.", "/./"}, []string{"/data", "/.x"}},
		{"KUBE-ESCAPE-005", "/run/docker.sock",
			[]string{"/var/run/docker.sock", "/run/docker.sock", "/var/run//docker.sock", "/var/./run/docker.sock/"},
			[]string{"/var/run/docker.sock.bak", "/srv/var/run/docker.sock", "/var/run"}},
		{"KUBE-CONTAINERD-SOCKET-001", "/run/containerd/containerd.sock",
			[]string{"/var/run/containerd/containerd.sock", "/run/containerd//containerd.sock/."},
			[]string{"/run/containerd", "/var/run/containerd/containerd.sock2"}},
		{"KUBE-ESCAPE-008", "/var/log",
			[]string{"/var/log", "/var/log/", "//var/./log"},
			[]string{"/var/log/pods", "/var/logs"}},
	}
	for _, tc := range cases {
		raw := ForKyverno(tc.ruleID, models.Finding{RuleID: tc.ruleID})
		pattern := hostpath.SpellingPattern(tc.canonical)
		if !strings.Contains(raw, "v.hostPath.path.matches('"+pattern+"')") {
			t.Errorf("%s: policy does not test v.hostPath.path against %s", tc.ruleID, pattern)
		}
		if strings.Contains(raw, "X(path)") {
			t.Errorf("%s: policy still uses the X(path) negation anchor, which rejects every hostPath", tc.ruleID)
		}
		re := regexp.MustCompile(pattern)
		for _, p := range tc.match {
			if !re.MatchString(p) {
				t.Errorf("%s: pattern does not match %q", tc.ruleID, p)
			}
		}
		for _, p := range tc.noMatch {
			if re.MatchString(p) {
				t.Errorf("%s: pattern matches %q", tc.ruleID, p)
			}
		}
	}
}
