// Package report - packed panels of the HTML report.
//
// A finding costs about 10 KB of HTML: its description, fix steps, attack
// scenario, and hop cards are full prose, and that prose is almost the same for
// every finding of a rule. A report that lists every finding is therefore large
// (8.6 MB for 811 findings on the e2e fixture) and very repetitive (the same
// page is 0.5 MB after gzip).
//
// To keep report.html small without removing content, each tab panel except
// the one that opens first is written gzip-compressed, as base64 text in a
// <script data-pack> element. report.js unpacks every panel with the browser's
// DecompressionStream before it starts, so the page that the reader uses is
// the same page as before. The panel that opens first stays plain HTML: it is
// small, and a reader without JavaScript still gets it.
package report

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"html/template"
)

// packedScriptType is the type attribute of the <script> element that holds a
// packed panel. The browser does not run a script of an unknown type, so the
// element is an inert container for the base64 text.
const packedScriptType = "application/x-kubesplaining-gzip"

// panelLabels maps a panel name to the tab label that the reader sees. The
// label goes into the note that takes the place of a panel that cannot be
// unpacked. A name that is not in this map is not a panel.
var panelLabels = map[string]string{
	"paths":          "Attack paths",
	"findings":       "Findings",
	"leastprivilege": "Least privilege",
	"compliance":     "Compliance",
	"crypto":         "Cryptography",
}

// panelRenderer renders the "panel-<name>" templates for the `panel` template
// function. tmpl is set after the template is parsed, because the function map
// must exist before the parse and the function needs the parsed template.
type panelRenderer struct {
	tmpl *template.Template
	// plain is the name of the panel that is written as plain HTML: the panel
	// of the tab that opens first.
	plain string
}

// render executes the "panel-<name>" template with data and returns the HTML
// that goes between the panel's <section> tags: the panel itself when name is
// the plain panel, and the packed form in all other cases.
//
// The packed form is written through the gzip and base64 writers as the
// template runs, so only the compressed text is held in memory.
func (p *panelRenderer) render(name string, data any) (template.HTML, error) {
	label, ok := panelLabels[name]
	if !ok {
		return "", fmt.Errorf("unknown report panel %q", name)
	}
	tmplName := "panel-" + name

	var out bytes.Buffer
	if name == p.plain {
		if err := p.tmpl.ExecuteTemplate(&out, tmplName, data); err != nil {
			return "", fmt.Errorf("render panel %q: %w", name, err)
		}
		return template.HTML(out.String()), nil
	}

	fmt.Fprintf(&out, `<script type="%s" data-pack="%s" data-label="%s">`, packedScriptType, name, label)
	b64 := base64.NewEncoder(base64.StdEncoding, &out)
	gz, err := gzip.NewWriterLevel(b64, gzip.BestCompression)
	if err != nil {
		return "", fmt.Errorf("pack panel %q: %w", name, err)
	}
	if err := p.tmpl.ExecuteTemplate(gz, tmplName, data); err != nil {
		return "", fmt.Errorf("render panel %q: %w", name, err)
	}
	if err := gz.Close(); err != nil {
		return "", fmt.Errorf("pack panel %q: %w", name, err)
	}
	if err := b64.Close(); err != nil {
		return "", fmt.Errorf("pack panel %q: %w", name, err)
	}
	// Without JavaScript nothing unpacks the panel, so say where the content is.
	fmt.Fprintf(&out, `</script><noscript><p class="banner">The %s section is stored compressed, and the page needs JavaScript to unpack it. Turn on JavaScript to read it. The <code>findings.json</code> file from the same scan has every finding.</p></noscript>`, label)
	return template.HTML(out.String()), nil
}
