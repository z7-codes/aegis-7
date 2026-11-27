package main

import (
	"fmt"
	"strings"
)

// generateReport produces a paste-ready VDP report. It never claims
// "non-duplicate" because private program databases are not accessible.
func generateReport(brand Brand, f *Finding, duplicateLocal bool) string {
	var b strings.Builder
	b.WriteString("# " + brand.Name + " — Finding Report\n\n")
	fmt.Fprintf(&b, "> %s · %s\n\n", brand.Tagline, brand.Footer)

	fmt.Fprintf(&b, "## 1. Title\n%s\n\n", valueOr(f.Title, "(untitled)"))
	fmt.Fprintf(&b, "## 2. Affected Asset\n%s\n\n", valueOr(f.Asset, "(not specified)"))

	b.WriteString("## 3. Summary\n")
	b.WriteString(valueOr(f.Summary, "(add a short factual summary)"))
	b.WriteString("\n\n")

	b.WriteString("## 4. Steps to Reproduce\n")
	b.WriteString(valueOr(f.Steps, "1. (add copy-pasteable steps)"))
	b.WriteString("\n\n")

	b.WriteString("## 5. Minimal PoC\n")
	b.WriteString(valueOr(f.PoC, "(no PoC recorded — do not submit)"))
	b.WriteString("\n\n")

	fmt.Fprintf(&b, "## 6. Impact\n%s\n\n", valueOr(f.Impact, "(describe realistic business impact)"))
	fmt.Fprintf(&b, "## 7. Severity\n%s\n\n", severityBlock(f))
	fmt.Fprintf(&b, "## 8. Remediation\n%s\n\n", valueOr(f.Remediation, "(add a concrete fix)"))

	fmt.Fprintf(&b, "## 9. Scope & Rules\n%s\n\n", valueOr(f.ScopeCompliance,
		"Tested only against assets explicitly listed in the authorized scope. No data access, state change, DoS, credential use, or WAF/block evasion was performed."))

	b.WriteString("## 10. Originality\n")
	b.WriteString(valueOr(f.Originality,
		"Observed independently during this authorized assessment. I cannot access the program's private duplicate database and make no claim about duplicate status."))
	b.WriteString("\n\n")

	fmt.Fprintf(&b, "## Validation state\n- validatedBy: %s\n- status: %s\n", valueOr(f.ValidatedBy, "pending"), valueOr(f.Status, "draft"))
	if duplicateLocal {
		b.WriteString("- localFingerprint: MATCH — this signature already exists in this operator's local findings DB\n")
	} else {
		b.WriteString("- localFingerprint: unique in this operator's local findings DB\n")
	}
	fmt.Fprintf(&b, "- fingerprint: %s\n", f.Fingerprint)
	b.WriteString("\n> Private Bugcrowd / HackerOne / program duplicate databases are not accessible to this tool. ")
	b.WriteString("No guarantee about duplicate status is made.\n")
	return b.String()
}

func severityBlock(f *Finding) string {
	parts := []string{}
	if f.Severity != "" {
		parts = append(parts, "Severity: "+f.Severity)
	}
	if f.CVSS != "" {
		parts = append(parts, "CVSS: "+f.CVSS)
	}
	if len(parts) == 0 {
		return "(assign severity with justification)"
	}
	return strings.Join(parts, " · ")
}

func valueOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}
