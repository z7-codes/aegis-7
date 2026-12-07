package main

import "strings"

const (
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifRuleID = "aegis7.finding"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifToolComponent `json:"driver"`
}

type sarifToolComponent struct {
	Name    string      `json:"name"`
	Version string      `json:"version,omitempty"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string      `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID             string            `json:"ruleId"`
	Level              string            `json:"level"`
	Message            sarifMessage      `json:"message"`
	Locations          []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties         map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func buildSARIF(findings []Finding, version string) sarifLog {
	results := make([]sarifResult, 0, len(findings))
	for _, finding := range findings {
		result := sarifResult{
			RuleID:  sarifRuleID,
			Level:   sarifLevel(finding.Severity),
			Message: sarifMessage{Text: valueOr(finding.Title, "(untitled finding)")},
			Properties: map[string]any{
				"aegis7.findingId":      finding.ID,
				"aegis7.status":         finding.Status,
				"aegis7.validatedBy":    finding.ValidatedBy,
				"aegis7.scopeCompliance": finding.ScopeCompliance,
				"aegis7.originality":    finding.Originality,
				"aegis7.duplicateLocal": finding.DuplicateLocal,
				"aegis7.summary":        finding.Summary,
				"aegis7.impact":         finding.Impact,
				"aegis7.remediation":    finding.Remediation,
			},
		}
		if finding.Asset != "" {
			result.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: finding.Asset},
				},
			}}
		}
		if finding.Fingerprint != "" {
			result.PartialFingerprints = map[string]string{
				"aegis7/fingerprint/v1": finding.Fingerprint,
			}
		}
		results = append(results, result)
	}

	return sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifToolComponent{
				Name:    "AEGIS-7",
				Version: version,
				Rules: []sarifRule{{
					ID:               sarifRuleID,
					ShortDescription: sarifMessage{Text: "Finding recorded by AEGIS-7"},
				}},
			}},
			Results: results,
		}},
	}
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	case "low", "info", "informational":
		return "note"
	default:
		return "warning"
	}
}
