package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/0hardik1/kubesplaining/internal/analyzer"
	"github.com/0hardik1/kubesplaining/internal/analyzer/pqc"
	"github.com/0hardik1/kubesplaining/internal/exclusions"
	"github.com/0hardik1/kubesplaining/internal/manifest"
	"github.com/0hardik1/kubesplaining/internal/models"
	"github.com/0hardik1/kubesplaining/internal/report"
	"github.com/spf13/cobra"
)

// NewScanResourceCmd returns the "scan-resource" subcommand, which analyzes a
// single Kubernetes manifest file offline without requiring cluster access.
func NewScanResourceCmd() *cobra.Command {
	var (
		inputFile          string
		resourceType       string
		exclusionsFile     string
		exclusionsPreset   string
		outputFormats      []string
		maxFindings        int
		allFindings        bool
		complianceFilters  []string
		customRulesDir     string
		remediationPatches bool
		pqcProfile         string
		pqcEnforce         bool
	)

	cmd := &cobra.Command{
		Use:   "scan-resource",
		Short: "Analyze a Kubernetes manifest file without cluster access",
		RunE: func(cmd *cobra.Command, args []string) error {
			if inputFile == "" {
				return fmt.Errorf("--input-file is required")
			}

			cryptoProfile, ok := pqc.ParseProfile(pqcProfile)
			if !ok {
				return fmt.Errorf("invalid --pqc-profile %q (must be nist or cnsa2)", pqcProfile)
			}

			snapshot, err := manifest.LoadSnapshot(inputFile, resourceType)
			if err != nil {
				return err
			}

			engine := analyzer.NewWithConfig(analyzer.Config{
				CustomRulesDir: customRulesDir,
				PQCProfile:     string(cryptoProfile),
				PQCEnforce:     pqcEnforce,
			})
			result, err := engine.Analyze(cmd.Context(), snapshot, analyzer.Options{
				Threshold:          models.SeverityLow,
				AdmissionMode:      analyzer.AdmissionModeOff,
				RemediationPatches: remediationPatches,
			})
			if err != nil {
				return err
			}
			findings := result.Findings

			cfg, err := loadExclusions(exclusionsPreset, exclusionsFile)
			if err != nil {
				return err
			}
			findings, _ = exclusions.Apply(cfg, findings)

			complianceSlugs, err := parseComplianceFilter(complianceFilters)
			if err != nil {
				return err
			}
			findings = applyComplianceFilter(findings, complianceSlugs)

			// The cap is for the table, which a person reads. JSON output is
			// for a program and always carries every finding.
			shown, truncation := report.Truncate(findings, maxFindings, allFindings)

			tableUsed, err := writeScanResourceOutput(cmd, findings, shown, outputFormats)
			if err != nil {
				return err
			}
			if tableUsed {
				printTruncationNotice(cmd.ErrOrStderr(), truncation)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&inputFile, "input-file", "", "Path to a YAML or JSON manifest")
	cmd.Flags().StringVar(&resourceType, "resource-type", "", "Optional resource type hint")
	cmd.Flags().StringVar(&exclusionsFile, "exclusions-file", "", "Path to a user-supplied exclusions YAML file (merged on top of --exclusions-preset)")
	cmd.Flags().StringVar(&exclusionsPreset, "exclusions-preset", "standard", "Built-in exclusions preset: standard|minimal|strict|none")
	cmd.Flags().StringSliceVar(&outputFormats, "output-format", []string{"table"}, "Output formats: table,json")
	cmd.Flags().IntVar(&maxFindings, "max-findings", 0, "Cap the table to the top N findings by severity/score. 0, the default, shows every finding. JSON output always carries every finding.")
	cmd.Flags().BoolVar(&allFindings, "all-findings", false, "Show every finding in the table. This is the default; the flag overrides --max-findings and stays for scripts that pass it.")
	cmd.Flags().StringSliceVar(&complianceFilters, "compliance", nil, "Filter findings to those mapped to one or more frameworks (repeatable / comma-separated). Supported: cis, nsa, pqc.")
	cmd.Flags().StringVar(&customRulesDir, "custom-rules", "", "Directory of user-supplied *.cel.yaml rules to evaluate alongside the built-in modules. See examples/custom-rules/ for the wire format.")
	cmd.Flags().BoolVar(&remediationPatches, "remediation-patches", false, "Attach structured remediation hints (kubectl patch, Kyverno / Gatekeeper policy, RBAC diff) to every finding. Off by default.")
	cmd.Flags().StringVar(&pqcProfile, "pqc-profile", "nist", "Post-quantum policy for the pqc module: nist (accept every NIST post-quantum standard) or cnsa2 (accept only ML-KEM-1024 and ML-DSA-87). See docs/pqc.md.")
	cmd.Flags().BoolVar(&pqcEnforce, "pqc-enforce", false, "Raise pqc findings for keys in the flagged class (RSA below 3072, P-256, EdDSA) to High: cert-manager Certificates, pod certificates and CA bundles in the manifest. Off by default: pqc findings are then Low or informational.")

	return cmd
}

// writeScanResourceOutput renders the manifest scan findings in each requested format (table or JSON) to the command's output streams.
// JSON gets all, the complete list; the table gets shown, the subset left by --max-findings. It reports whether the table format was
// written, so the caller prints the "showing top N" notice only when a capped view was in fact printed.
func writeScanResourceOutput(cmd *cobra.Command, all []models.Finding, shown []models.Finding, formats []string) (bool, error) {
	normalized := make([]string, 0, len(formats))
	seen := map[string]struct{}{}
	for _, format := range formats {
		format = strings.ToLower(strings.TrimSpace(format))
		if format == "" {
			continue
		}
		if _, ok := seen[format]; ok {
			continue
		}
		seen[format] = struct{}{}
		normalized = append(normalized, format)
	}

	tableUsed := false
	for _, format := range normalized {
		switch format {
		case "json":
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(all); err != nil {
				return tableUsed, err
			}
		case "table":
			tableUsed = true
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			if _, err := fmt.Fprintln(writer, "SEVERITY\tRULE ID\tRESOURCE\tTITLE"); err != nil {
				return tableUsed, err
			}
			for _, finding := range shown {
				resource := "-"
				if finding.Resource != nil {
					resource = finding.Resource.Kind + "/" + finding.Resource.Name
				}
				if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", finding.Severity, finding.RuleID, resource, finding.Title); err != nil {
					return tableUsed, err
				}
			}
			if len(shown) == 0 {
				if _, err := fmt.Fprintln(writer, "INFO\t-\t-\tNo findings"); err != nil {
					return tableUsed, err
				}
			}
			if err := writer.Flush(); err != nil {
				return tableUsed, err
			}
		default:
			return tableUsed, fmt.Errorf("unsupported scan-resource output format %q", format)
		}
	}

	if len(all) > 0 {
		_, err := fmt.Fprintf(cmd.ErrOrStderr(), "findings: %d\n", len(all))
		return tableUsed, err
	}

	_, err := fmt.Fprintln(os.Stderr, "findings: 0")
	return tableUsed, err
}
