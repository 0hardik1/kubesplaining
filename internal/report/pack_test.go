package report

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/models"
)

// packedPanelRE matches one packed panel as panelRenderer.render writes it:
// the <script> element with the base64 text, then the <noscript> note.
var packedPanelRE = regexp.MustCompile(`(?s)<script type="` + regexp.QuoteMeta(packedScriptType) + `" data-pack="([a-z]+)" data-label="[^"]*">([A-Za-z0-9+/=]*)</script><noscript>.*?</noscript>`)

// unpackPanels does in Go what report.js does in the browser: it puts the
// content of each packed panel in the place of its <script> element. The
// second result lists the names of the panels that were packed, in page order.
func unpackPanels(t *testing.T, html string) (string, []string) {
	t.Helper()
	var names []string
	out := packedPanelRE.ReplaceAllStringFunc(html, func(m string) string {
		parts := packedPanelRE.FindStringSubmatch(m)
		names = append(names, parts[1])
		compressed, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatalf("panel %q is not base64: %v", parts[1], err)
		}
		gz, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatalf("panel %q is not gzip: %v", parts[1], err)
		}
		plain, err := io.ReadAll(gz)
		if err != nil {
			t.Fatalf("unpack panel %q: %v", parts[1], err)
		}
		return string(plain)
	})
	return out, names
}

// readReportHTML reads report.html from dir and unpacks its packed panels, so
// a test sees the page that the browser has after report.js ran. Tests that
// look for a finding in the page must use it: the raw file holds the detail
// tabs compressed, so a "must not contain" check on the raw file always passes.
func readReportHTML(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "report.html"))
	if err != nil {
		t.Fatalf("read report.html: %v", err)
	}
	html, _ := unpackPanels(t, string(raw))
	return html
}

// packFixture is a small report with content on every tab: an attack path, a
// flat finding that maps to a compliance control, and a least-privilege
// finding.
func packFixture() []models.Finding {
	from := models.SubjectRef{Kind: "ServiceAccount", Name: "risky", Namespace: "default"}
	return []models.Finding{
		pathFinding("KUBE-PRIVESC-PATH-CLUSTER-ADMIN", "cluster_admin_equivalent", "risky", models.SeverityCritical, 9.8, []models.EscalationHop{
			{Step: 1, Action: "impersonate", FromSubject: from, Permission: "impersonate users", Gains: "cluster-admin"},
		}),
		{
			ID:          "f-flat",
			RuleID:      "KUBE-PRIVESC-009",
			Severity:    models.SeverityHigh,
			Score:       7.5,
			Category:    models.CategoryPrivilegeEscalation,
			Title:       "RBAC bind/escalate permission",
			Description: "only-in-the-findings-tab marker",
			Subject:     &from,
			Tags:        []string{"module:rbac"},
		},
	}
}

// TestHTMLReportPacksDetailPanels checks the contract between pack.go and
// report.js: the Summary tab is plain HTML, each other tab is one packed
// <script data-pack> element inside its <section>, and the packed text unpacks
// to the panel.
func TestHTMLReportPacksDetailPanels(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	if _, err := Write(tmpDir, []string{"html"}, models.NewSnapshot(), packFixture()); err != nil {
		t.Fatalf("Write html: %v", err)
	}
	rawBytes, err := os.ReadFile(filepath.Join(tmpDir, "report.html"))
	if err != nil {
		t.Fatalf("read report.html: %v", err)
	}
	raw := string(rawBytes)
	html, packed := unpackPanels(t, raw)

	if got, want := strings.Join(packed, ","), "paths,findings,leastprivilege"; got != want {
		t.Errorf("packed panels = %q, want %q", got, want)
	}

	// The page that the reader gets before any script runs: the tab bar, the
	// Summary tab, and an empty <section> with a packed element for each of
	// the other tabs.
	for _, want := range []string{
		`id="tabbtn-summary"`,
		`id="tabbtn-paths"`,
		`id="tabbtn-findings"`,
		`class="card recon-card"`,
		`<section class="panel" data-tab="paths" id="tab-paths" role="tabpanel" aria-labelledby="tabbtn-paths"><script type="application/x-kubesplaining-gzip" data-pack="paths" data-label="Attack paths">`,
		`<section class="panel" data-tab="findings" id="tab-findings" role="tabpanel" aria-labelledby="tabbtn-findings"><script type="application/x-kubesplaining-gzip" data-pack="findings" data-label="Findings">`,
		`<noscript><p class="banner">The Findings section is stored compressed`,
		`</noscript></section>`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("raw report.html does not contain %q", want)
		}
	}
	// The detail tabs are not in the raw file as plain HTML.
	for _, absent := range []string{
		"only-in-the-findings-tab marker",
		`id="findings-search-input"`,
		`class="ap-svg"`,
	} {
		if strings.Contains(raw, absent) {
			t.Errorf("raw report.html holds %q as plain HTML, so that panel is not packed", absent)
		}
	}
	// They are in the unpacked page.
	for _, want := range []string{
		"only-in-the-findings-tab marker",
		`id="findings-search-input"`,
		`class="ap-svg"`,
		`class="path-row" data-path="0"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("unpacked report.html does not contain %q", want)
		}
	}
	if strings.Contains(html, "data-pack=") || strings.Contains(html, "<noscript>") {
		t.Errorf("unpackPanels left a packed element in the page, so the pattern does not match what pack.go writes")
	}
	// report.js finds the packed elements with this selector and unpacks them
	// with this format. A change on one side must change the other.
	for _, want := range []string{`$$('script[data-pack]')`, `new DecompressionStream('gzip')`} {
		if !strings.Contains(reportScript, want) {
			t.Errorf("report.js does not contain %q", want)
		}
	}
}

// TestHTMLReportKeepsFirstTabPlain checks that the tab that opens first is
// never packed. In --least-privilege-only mode that tab is Least privilege,
// and it is the only panel, so a packed one would leave a reader without
// JavaScript with an empty page.
func TestHTMLReportKeepsFirstTabPlain(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	opts := Options{DefaultTab: "leastprivilege", LeastPrivilegeOnly: true}
	if _, err := WriteWithOptions(tmpDir, []string{"html"}, models.NewSnapshot(), packFixture(), models.AdmissionSummary{}, models.TruncationInfo{}, opts); err != nil {
		t.Fatalf("Write html: %v", err)
	}
	rawBytes, err := os.ReadFile(filepath.Join(tmpDir, "report.html"))
	if err != nil {
		t.Fatalf("read report.html: %v", err)
	}
	raw := string(rawBytes)

	if _, packed := unpackPanels(t, raw); len(packed) != 0 {
		t.Errorf("packed panels = %v, want none: the only panel is the one that opens first", packed)
	}
	for _, want := range []string{
		`<body data-active-tab="leastprivilege">`,
		`<h1>Least privilege</h1>`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("raw report.html does not contain %q", want)
		}
	}
}

// TestPackedReportIsSmaller guards the reason the panels are packed. The
// fixture repeats the per-finding prose the way a real scan does: the same
// rule fires on many subjects.
func TestPackedReportIsSmaller(t *testing.T) {
	t.Parallel()

	var findings []models.Finding
	for i := 0; i < 200; i++ {
		subject := models.SubjectRef{Kind: "ServiceAccount", Name: fmt.Sprintf("sa-%03d", i), Namespace: "default"}
		findings = append(findings, models.Finding{
			ID:               "f-" + subject.Name,
			RuleID:           "KUBE-PRIVESC-009",
			Severity:         models.SeverityHigh,
			Score:            7.5,
			Category:         models.CategoryPrivilegeEscalation,
			Title:            "RBAC bind/escalate permission",
			Description:      "Subject `" + subject.Name + "` holds bind or escalate on RBAC roles. With bind, a subject can grant a role that it does not hold. With escalate, it can add permissions to a role that it does not hold.",
			Impact:           "Compromise of `" + subject.Name + "` gives the attacker any permission in the cluster.",
			Remediation:      "Remove bind and escalate from the role that `" + subject.Name + "` holds.",
			AttackScenario:   []string{"Attacker gets the token of `" + subject.Name + "`.", "Attacker binds itself to cluster-admin.", "Attacker reads every Secret."},
			Subject:          &subject,
			Tags:             []string{"module:rbac"},
			RemediationSteps: []string{"Find the binding.", "Remove the verbs.", "Run the scan again."},
		})
	}

	tmpDir := t.TempDir()
	if _, err := Write(tmpDir, []string{"html"}, models.NewSnapshot(), findings); err != nil {
		t.Fatalf("Write html: %v", err)
	}
	rawBytes, err := os.ReadFile(filepath.Join(tmpDir, "report.html"))
	if err != nil {
		t.Fatalf("read report.html: %v", err)
	}
	html, _ := unpackPanels(t, string(rawBytes))

	if got := strings.Count(html, `class="instance finding"`); got != len(findings) {
		t.Fatalf("unpacked report lists %d findings, want %d", got, len(findings))
	}
	// On this fixture the file is about a sixth of the unpacked page. Half is
	// a loose limit that still fails when the Findings panel is written as
	// plain HTML again.
	if len(rawBytes)*2 > len(html) {
		t.Errorf("report.html is %d bytes and unpacks to %d bytes: want less than half", len(rawBytes), len(html))
	}
}
