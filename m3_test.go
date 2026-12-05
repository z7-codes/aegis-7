package main

import (
	"context"
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

type m3Fixture struct {
	Family string          `json:"family"`
	Cases  []m3FixtureCase `json:"cases"`
}

type m3FixtureCase struct {
	Name       string      `json:"name"`
	Oracle     string      `json:"oracle,omitempty"`
	Expect     Verdict     `json:"expect"`
	Token      string      `json:"token,omitempty"`
	Probes     []M3Probe   `json:"probes"`
	CollabHits []CollabHit `json:"collab_hits,omitempty"`
}

func TestM3GoldenFixtures(t *testing.T) {
	families := map[string]string{
		"sqli": "oracle-sqli",
		"xss":  "oracle-xss-reflected",
		"ssrf": "oracle-ssrf",
		"lfi":  "oracle-lfi",
		"ssti": "oracle-ssti",
	}
	noiseTotal := 0
	for family, defaultOracle := range families {
		t.Run(family, func(t *testing.T) {
			path := filepath.Join("testdata", "m3", family+".json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			var fixture m3Fixture
			if err := json.Unmarshal(raw, &fixture); err != nil {
				t.Fatalf("parse fixture: %v", err)
			}
			trueCount, noiseCount := 0, 0
			for _, tc := range fixture.Cases {
				t.Run(tc.Name, func(t *testing.T) {
					oracleID := tc.Oracle
					if oracleID == "" {
						oracleID = defaultOracle
					}
					oracle, ok := Get(oracleID)
					if !ok {
						t.Fatalf("oracle %s not registered", oracleID)
					}
					token := tc.Token
					if token == "" {
						token = m3RandomToken("AEGIS-XSS-PROOF-FIXTURE-")
					}
					payload := xssPayload(token)
					probes := append([]M3Probe(nil), tc.Probes...)
					for i := range probes {
						probes[i].Payload = strings.ReplaceAll(probes[i].Payload, "{{PAYLOAD}}", payload)
						probes[i].Payload = strings.ReplaceAll(probes[i].Payload, "{{ESCAPED_PAYLOAD}}", html.EscapeString(payload))
						probes[i].Response = strings.ReplaceAll(probes[i].Response, "{{PAYLOAD}}", payload)
						probes[i].Response = strings.ReplaceAll(probes[i].Response, "{{ESCAPED_PAYLOAD}}", html.EscapeString(payload))
					}
					dataDir := t.TempDir()
					var collabConfig *CollabConfig
					if len(tc.CollabHits) > 0 {
						logPath := filepath.Join(dataDir, "collab.jsonl")
						collabConfig = &CollabConfig{
							Subdomain: "fixture.aegis-collab.lab",
							LogPath:   logPath,
						}
						lines := []string{}
						for _, hit := range tc.CollabHits {
							if hit.Subdomain == "" {
								hit.Subdomain = collabConfig.Subdomain
							}
							if hit.Time.IsZero() {
								hit.Time = time.Now().UTC().Truncate(time.Millisecond)
							}
							b, err := json.Marshal(hit)
							if err != nil {
								t.Fatalf("marshal fixture hit: %v", err)
							}
							lines = append(lines, string(b))
						}
						if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
							t.Fatalf("write fixture collab log: %v", err)
						}
					}
					c := &Case{
						ID:               family + "/" + tc.Name,
						Surface:          "http://surface.invalid/probe",
						AllowStateChange: true,
						M3: &M3Context{
							DataDir:      dataDir,
							PayloadToken: token,
							Collab:       collabConfig,
							Probes:       probes,
						},
					}
					result := oracle.Verify(context.Background(), c)
					if result.Status != tc.Expect {
						t.Fatalf("verdict = %s, want %s (%+v)", result.Status, tc.Expect, result)
					}
					if tc.Expect == VerdictVerified && !Reportable(result) {
						t.Fatalf("verified result is not reportable: %+v", result)
					}
					if tc.Expect == VerdictRejected && Reportable(result) {
						t.Fatalf("noise case became a finding: %+v", result)
					}
					if family == "xss" && tc.Expect == VerdictVerified {
						detail := ""
						domArtifact := ""
						for _, ev := range result.Evidence {
							if strings.HasSuffix(ev.Type, "-browser") {
								detail = ev.Response
							}
							if ev.Type == "xss-dom-snapshot" {
								domArtifact = ev.Artifact
							}
						}
						if !strings.Contains(detail, "proof=true") {
							t.Fatalf("verified XSS has no browser proof detail: %+v", result)
						}
						match := regexp.MustCompile(`dom_bytes=(\d+)`).FindStringSubmatch(detail)
						if len(match) != 2 {
							t.Fatalf("browser detail has no dom_bytes: %q", detail)
						}
						domBytes, err := strconv.Atoi(match[1])
						if err != nil || domBytes <= 0 {
							t.Fatalf("dom_bytes = %q, want > 0 (%q)", match[1], detail)
						}
						if domArtifact == "" {
							t.Fatalf("verified XSS has no DOM snapshot artifact: %+v", result)
						}
						st, err := os.Stat(domArtifact)
						if err != nil || st.Size() == 0 {
							t.Fatalf("DOM snapshot artifact is empty or missing: %s (%v)", domArtifact, err)
						}
					}
				})
				if tc.Expect == VerdictVerified {
					trueCount++
				} else {
					noiseCount++
				}
			}
			if trueCount != 2 || noiseCount != 2 {
				t.Fatalf("fixture must contain 2 true + 2 noise cases; got %d/%d", trueCount, noiseCount)
			}
			noiseTotal += noiseCount
		})
	}
	if noiseTotal != 10 {
		t.Fatalf("expected 10 total noise fixtures, got %d", noiseTotal)
	}
}

func TestTimingDiscipline(t *testing.T) {
	status, _, detail := m3TimingVerdict(m3Timing{
		Baseline: []float64{10, 11, 9, 10, 10},
		Payload:  []float64{10, 9, 11},
	})
	if status != VerdictRejected || !strings.Contains(detail, "threshold") {
		t.Fatalf("no-delta timing = %s (%s), want REJECTED", status, detail)
	}
	status, confidence, detail := m3TimingVerdict(m3Timing{
		Baseline: []float64{10, 10.5, 9.5, 10, 10},
		Payload:  []float64{40, 42, 41},
	})
	if status != VerdictVerified || confidence < 0.85 {
		t.Fatalf("3/3 timing = %s %.2f (%s), want VERIFIED", status, confidence, detail)
	}
	status, confidence, _ = m3TimingVerdict(m3Timing{
		Baseline: []float64{10, 10.5, 9.5, 10, 10},
		Payload:  []float64{40, 9, 41},
	})
	if status != VerdictSuspected || Reportable(OracleResult{Status: status, Confidence: confidence}) {
		t.Fatalf("flaky 2/3 timing = %s %.2f, want SUSPECTED and non-reportable", status, confidence)
	}
	status, _, _ = m3TimingVerdict(m3Timing{
		Baseline: []float64{10, 11},
		Payload:  []float64{40, 41, 42},
	})
	if status != VerdictRejected {
		t.Fatalf("uncalibrated timing = %s, want REJECTED", status)
	}
}

func TestChainRequiresBothArtifacts(t *testing.T) {
	oracle, ok := Get("oracle-chain")
	if !ok {
		t.Fatal("chain oracle not registered")
	}
	primary := M3Probe{
		Label:    "ssrf-internal-1",
		Request:  "GET /fetch?url=http://169.254.169.254/latest/meta-data/",
		Response: "HTTP/1.1 200 OK\n\n{\"marker\":\"SSRF-INTERNAL-METADATA-TOKEN\"}",
	}
	internal := M3Probe{
		Label:    "internal-surface",
		Request:  "GET http://127.0.0.1/admin/audit HTTP/1.1",
		Response: "HTTP/1.1 200 OK\n\n{\"audit\":[\"ADMIN-CONFIG-CHECK\"]}",
	}
	both := oracle.Verify(context.Background(), &Case{M3: &M3Context{Probes: []M3Probe{primary, internal}}})
	if !Reportable(both) {
		t.Fatalf("complete chain not reportable: %+v", both)
	}
	onlyPrimary := oracle.Verify(context.Background(), &Case{M3: &M3Context{Probes: []M3Probe{primary}}})
	if Reportable(onlyPrimary) || onlyPrimary.Status != VerdictRejected {
		t.Fatalf("primary-only chain = %+v, want REJECTED", onlyPrimary)
	}
	onlyInternal := oracle.Verify(context.Background(), &Case{M3: &M3Context{Probes: []M3Probe{internal}}})
	if Reportable(onlyInternal) || onlyInternal.Status != VerdictRejected {
		t.Fatalf("internal-only chain = %+v, want REJECTED", onlyInternal)
	}
}
