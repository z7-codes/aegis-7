package main

import "testing"

func TestBuildSARIFMapsFindingsAndSeverity(t *testing.T) {
	report := buildSARIF([]Finding{
		{ID: "f-high", Title: "High finding", Asset: "https://example.test/api", Severity: "HIGH", Status: "validated", ValidatedBy: "human", Fingerprint: "fp-high"},
		{ID: "f-medium", Title: "Medium finding", Severity: "medium"},
		{ID: "f-low", Title: "Low finding", Severity: "low"},
		{ID: "f-unknown", Title: "Unknown finding", Severity: "unrated"},
	}, "1.2.3")

	if report.Schema != sarifSchema || report.Version != "2.1.0" {
		t.Fatalf("unexpected SARIF metadata: schema=%q version=%q", report.Schema, report.Version)
	}
	if len(report.Runs) != 1 {
		t.Fatalf("expected one run, got %d", len(report.Runs))
	}
	run := report.Runs[0]
	if run.Tool.Driver.Name != "AEGIS-7" || run.Tool.Driver.Version != "1.2.3" {
		t.Fatalf("unexpected tool metadata: %#v", run.Tool.Driver)
	}
	if len(run.Results) != 4 {
		t.Fatalf("expected four results, got %d", len(run.Results))
	}
	wantLevels := []string{"error", "warning", "note", "warning"}
	for i, want := range wantLevels {
		if run.Results[i].Level != want {
			t.Errorf("result %d level = %q, want %q", i, run.Results[i].Level, want)
		}
	}

	result := run.Results[0]
	if result.RuleID != sarifRuleID || result.Message.Text != "High finding" {
		t.Fatalf("unexpected result identity: %#v", result)
	}
	if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation.ArtifactLocation.URI != "https://example.test/api" {
		t.Fatalf("asset location missing from result: %#v", result.Locations)
	}
	if result.PartialFingerprints["aegis7/fingerprint/v1"] != "fp-high" {
		t.Fatalf("fingerprint missing from result: %#v", result.PartialFingerprints)
	}
	if result.Properties["aegis7.validatedBy"] != "human" || result.Properties["aegis7.status"] != "validated" {
		t.Fatalf("validation state missing from result: %#v", result.Properties)
	}
}

func TestBuildSARIFReturnsEmptyResultsArray(t *testing.T) {
	report := buildSARIF(nil, "dev")
	if len(report.Runs) != 1 {
		t.Fatalf("expected one run for empty findings, got %d", len(report.Runs))
	}
	if report.Runs[0].Results == nil || len(report.Runs[0].Results) != 0 {
		t.Fatalf("expected an empty results array, got %#v", report.Runs[0].Results)
	}
}
