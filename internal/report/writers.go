// Package report — format writers and graph payload marshaling. writeJSON / writeCSV /
// writeHTML are the per-format outputs dispatched from Write; SARIF lives in sarif.go.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"strings"

	"github.com/0hardik1/kubesplaining/internal/models"
)

// glossaryHover is the slice of a GlossaryEntry the hover definitions need. The long
// form and docs link render server-side in each finding's Background block, so they
// stay out of the inline JSON.
type glossaryHover struct {
	Title string `json:"Title"`
	Short string `json:"Short"`
}

// marshalGlossary serializes the hover half of the glossary for inline embedding in a
// <script type="application/json"> block. encoding/json escapes <, >, & to \uXXXX by
// default, which prevents the JSON from breaking out of the script tag. On the
// (essentially impossible) case of a marshal failure we degrade to "{}" so the page
// still loads with hovers off.
func marshalGlossary(g map[string]GlossaryEntry) template.JS {
	out := make(map[string]glossaryHover, len(g))
	for k, e := range g {
		out[k] = glossaryHover{Title: e.Title, Short: e.Short}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return template.JS("{}")
	}
	return template.JS(b)
}

// writeJSON writes findings as an indented JSON array at path.
func writeJSON(path string, findings []models.Finding) error {
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create json report: %w", err)
	}
	defer func() { _ = file.Close() }()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(findings); err != nil {
		return fmt.Errorf("encode json report: %w", err)
	}

	return nil
}

// writeCSV writes findings as a triage-friendly CSV with one row per finding and a fixed column order.
func writeCSV(path string, findings []models.Finding) error {
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create csv report: %w", err)
	}
	defer func() { _ = file.Close() }()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	if err := writer.Write([]string{
		"Finding ID",
		"Severity",
		"Score",
		"Category",
		"Scope",
		"Scope Detail",
		"Impact",
		"Subject Kind",
		"Subject Name",
		"Subject Namespace",
		"Resource",
		"Title",
		"Description",
		"Remediation",
		"Reference URL",
	}); err != nil {
		return fmt.Errorf("write csv header: %w", err)
	}

	for _, finding := range findings {
		resourceName := ""
		if finding.Resource != nil {
			resourceName = finding.Resource.Key()
		}

		subjectKind := ""
		subjectName := ""
		subjectNamespace := ""
		if finding.Subject != nil {
			subjectKind = finding.Subject.Kind
			subjectName = finding.Subject.Name
			subjectNamespace = finding.Subject.Namespace
		}

		reference := ""
		if len(finding.References) > 0 {
			reference = finding.References[0]
		}

		record := []string{
			finding.ID,
			string(finding.Severity),
			fmt.Sprintf("%.1f", finding.Score),
			string(finding.Category),
			string(finding.Scope.Level),
			finding.Scope.Detail,
			finding.Impact,
			subjectKind,
			subjectName,
			subjectNamespace,
			resourceName,
			finding.Title,
			finding.Description,
			finding.Remediation,
			reference,
		}

		if err := writer.Write(record); err != nil {
			return fmt.Errorf("write csv row: %w", err)
		}
	}

	return writer.Error()
}

// writeHTMLWithOptions renders the embedded htmlTemplate with findings-derived data plus
// CLI-supplied Options (default tab, audit-log window summary) and writes a
// self-contained report page. Callers that don't need Options pass Options{}; there is no
// shorter helper because Options is a small zero-value-friendly struct and every concrete
// caller already constructs it.
func writeHTMLWithOptions(path string, snapshot models.Snapshot, findings []models.Finding, admission models.AdmissionSummary, truncation models.TruncationInfo, opts Options) error {
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create html report: %w", err)
	}
	defer func() { _ = file.Close() }()

	// The tab that opens first is written as plain HTML, and the other panels
	// are packed. See pack.go.
	panels := &panelRenderer{plain: opts.DefaultTab}
	if panels.plain == "" {
		panels.plain = "summary"
	}

	tmpl, err := template.New("report").Funcs(template.FuncMap{
		// panel renders the "panel-<name>" template for one tab: as plain HTML
		// for the tab that opens first, gzip-compressed for the others.
		"panel": panels.render,
		"lower": func(value any) string {
			return strings.ToLower(fmt.Sprint(value))
		},
		"sevClass": func(s any) string {
			switch strings.ToUpper(fmt.Sprint(s)) {
			case "CRITICAL":
				return "crit"
			case "HIGH":
				return "high"
			case "MEDIUM":
				return "med"
			case "LOW":
				return "low"
			default:
				return "info"
			}
		},
		"sevShort": func(s any) string {
			return strings.ToUpper(fmt.Sprint(s))
		},
		// sevLabel is the reader-facing severity word ("Critical"); the CSS
		// upper-cases it where a pill wants capitals.
		"sevLabel": func(s any) string {
			switch strings.ToUpper(fmt.Sprint(s)) {
			case "CRITICAL":
				return "Critical"
			case "HIGH":
				return "High"
			case "MEDIUM":
				return "Medium"
			case "LOW":
				return "Low"
			default:
				return "Info"
			}
		},
		"subject": func(subject *models.SubjectRef) string {
			if subject == nil {
				return "-"
			}
			if subject.Namespace == "" {
				return fmt.Sprintf("%s/%s", subject.Kind, subject.Name)
			}
			return fmt.Sprintf("%s/%s/%s", subject.Kind, subject.Namespace, subject.Name)
		},
		"resource": func(resource *models.ResourceRef) string {
			if resource == nil {
				return "-"
			}
			if resource.Namespace == "" {
				return fmt.Sprintf("%s/%s", resource.Kind, resource.Name)
			}
			return fmt.Sprintf("%s/%s/%s", resource.Kind, resource.Namespace, resource.Name)
		},
		// subjectCode / resourceCode emit a <code> wrapper annotated with data-glossary-key
		// when the Kind has a Glossary entry. The JS layer reuses the existing .kp-tooltip
		// element to pop the entry on hover. Falls back to a plain <code> when no glossary
		// match exists, so unknown kinds keep their inline-code styling without becoming
		// "hoverable for nothing."
		"subjectCode": func(s *models.SubjectRef) template.HTML {
			if s == nil {
				return template.HTML("<code>-</code>")
			}
			label := template.HTMLEscapeString(subjectDisplay(s))
			if key := GlossaryKeyForSubject(s); key != "" {
				return template.HTML(`<code class="gloss" tabindex="0" data-glossary-key="` +
					template.HTMLEscapeString(key) + `">` + label + `</code>`)
			}
			return template.HTML("<code>" + label + "</code>")
		},
		"resourceCode": func(r *models.ResourceRef) template.HTML {
			if r == nil {
				return template.HTML("<code>-</code>")
			}
			label := template.HTMLEscapeString(resourceDisplay(r))
			if key := GlossaryKeyForResource(r); key != "" {
				return template.HTML(`<code class="gloss" tabindex="0" data-glossary-key="` +
					template.HTMLEscapeString(key) + `">` + label + `</code>`)
			}
			return template.HTML("<code>" + label + "</code>")
		},
		"json": func(raw json.RawMessage) string {
			if len(raw) == 0 {
				return ""
			}
			var payload any
			if err := json.Unmarshal(raw, &payload); err != nil {
				return string(raw)
			}
			pretty, err := json.MarshalIndent(payload, "", "  ")
			if err != nil {
				return string(raw)
			}
			return string(pretty)
		},
		"score": func(v float64) string {
			return fmt.Sprintf("%.1f", v)
		},
		"add":      func(a, b int) int { return a + b },
		"sub":      func(a, b int) int { return a - b },
		"div":      func(a, b int) int { return a / b },
		"catKey":   func(c models.RiskCategory) string { return categoryCSSKey(c) },
		"catLabel": func(c models.RiskCategory) string { return categoryLabel(c) },
		"scopeLabel": func(level models.ScopeLevel) string {
			return level.Label()
		},
		// scopeDetailHTML renders a scope detail string with backtick-quoted spans wrapped in <code>.
		// Subject/resource keys like `prod/svc-a` become <code>prod/svc-a</code> for visual emphasis
		// without forcing analyzers to ship raw HTML.
		"scopeDetailHTML": func(detail string) template.HTML {
			return template.HTML(renderInlineCode(detail))
		},
		// descriptionHTML splits a description into <p> blocks on blank lines and inline-renders
		// backtick spans as <code>. Analyzers can write 1-3 short paragraphs separated by "\n\n".
		"descriptionHTML": func(description string) template.HTML {
			return template.HTML(renderParagraphs(description))
		},
		// remediationStepHTML inline-renders a single remediation step, allowing backtick code spans.
		"remediationStepHTML": func(step string) template.HTML {
			return template.HTML(renderInlineCode(step))
		},
		// inlineHTML renders any analyzer-supplied single-line text (titles, impact,
		// attack-scenario steps, remediation summary) with the same `code` / **bold**
		// markdown subset as descriptions, so backticks and bold markers don't appear
		// raw in the static Findings tab.
		"inlineHTML": func(text string) template.HTML {
			return template.HTML(renderInlineCode(text))
		},
		// evidenceHTML renders Finding.Evidence as a labeled grid with chips and glossary
		// hints rather than raw JSON. The original payload is still available below in a
		// "Show raw JSON" sub-details emitted by the template.
		"evidenceHTML": func(raw json.RawMessage) template.HTML {
			return renderEvidence(raw)
		},
		// escalationPathHTML renders Finding.EscalationPath as a numbered ordered list of
		// per-hop step cards. Returns "" for empty input so the template gate suppresses
		// the surrounding section on non-privesc findings.
		"escalationPathHTML": func(hops []models.EscalationHop) template.HTML {
			return renderEscalationPath(hops)
		},
		// alternatePathHTML renders Finding.AlternateEscalationPath: a route to the same
		// sink that survives cutting the binding the remediation hint recommends removing.
		// Returns "" for empty input so the template gate suppresses the whole block. Empty
		// does not mean the recommended fix is sufficient: it means no surviving route was
		// found within the search depth. See AlternateEscalationPath's doc comment for the
		// other causes an empty result can have.
		//
		// primary is the finding's own EscalationPath, passed so the lead-in can name the
		// binding the cut pass actually evaluated. Every call site has it in scope.
		"alternatePathHTML": func(alt, primary []models.EscalationHop) template.HTML {
			return renderEscalationPathVariant(alt, "alternate", alternateCutBinding(primary))
		},
		// alternateSummaryLabel is the <summary> line for the collapsed alternate block. It
		// names the evaluated cut instead of asserting that "this fix" fails, because the
		// fix under Remediation is often broader than the cut that was simulated.
		"alternateSummaryLabel": func(alt, primary []models.EscalationHop) template.HTML {
			return alternateSummaryHTML(alt, primary)
		},
		// ruleEducationHTML returns a "Background" block of glossary/technique
		// definitions for a rule's findings (subject kind, resource kind, technique),
		// rendered once per rule card. Returns "" when no entries apply, gating the
		// wrapper.
		"ruleEducationHTML": func(findings []models.Finding) template.HTML {
			return renderRuleEducation(findings)
		},
		// scoringTooltip exposes the structured ScoringBreakdown for templates that
		// want to drive an expandable row instead of a `title` tooltip. When an
		// analyzer has populated Finding.ScoreFactors the breakdown carries the
		// per-factor values; otherwise HasFactors is false and only Score is set.
		"scoringTooltip": func(f models.Finding) ScoringBreakdown {
			return BuildScoringTooltip(f)
		},
		// scoringTooltipText returns the plain-text "Score 7.4 = base 6.0 × exploit 1.2
		// × blast 1.0 + chain 0.2" string the HTML template attaches to the score
		// badge as a `title="…"` attribute (STRATEGY.md:155, plan slot W1 #6). Falls
		// back to "Score 7.4" when ScoreFactors is nil so the tooltip degrades
		// gracefully on hand-picked-score findings.
		"scoringTooltipText": func(f models.Finding) string {
			return renderScoringTooltip(f)
		},
		"pluralize": func(n int, singular, plural string) string {
			if n == 1 {
				return singular
			}
			return plural
		},
	}).Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("parse html template: %w", err)
	}
	panels.tmpl = tmpl

	data := BuildHTMLData(snapshot, findings)
	data.Admission = admission
	data.Truncation = truncation
	// Re-build the Least Privilege section with the UsageInfo from opts so the tab can
	// show the audit-log window header. BuildHTMLData itself builds it with nil
	// usageInfo (the legacy path) — overwriting here keeps both call paths working.
	data.LeastPrivilege = buildLeastPrivilegeSection(snapshot, findings, opts.UsageInfo)
	data.DefaultTab = opts.DefaultTab
	data.UsageInfo = opts.UsageInfo
	data.LeastPrivilegeOnly = opts.LeastPrivilegeOnly
	data.MaxPrivescDepth = opts.MaxPrivescDepth
	// The Cryptography tab is built here, not in BuildHTMLData, because it
	// needs the --pqc-profile value the scan ran with.
	if !opts.PQCSkipped {
		data.Crypto = buildCryptoSection(snapshot, opts.PQCProfile)
		data.Crypto.linkRules(data.AnchorByID)
	}

	if err := tmpl.Execute(file, data); err != nil {
		return fmt.Errorf("render html report: %w", err)
	}
	return nil
}
