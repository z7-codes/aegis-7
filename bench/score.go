// Package bench contains the deterministic scoring model for the M1.5 local
// benchmark lab. It does not perform discovery or exploitation: it scores
// SeedResult records produced by the bench runner against a seed manifest.
package bench

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Suite identifies which pinned compose profile produced a result.
type Suite string

const (
	SuiteEasy     Suite = "easy"
	SuiteHardened Suite = "hardened"
	SuiteAll      Suite = "all"
)

// ParseSuite validates the CLI --suite value.
func ParseSuite(value string) (Suite, error) {
	switch Suite(strings.ToLower(strings.TrimSpace(value))) {
	case SuiteEasy:
		return SuiteEasy, nil
	case SuiteHardened:
		return SuiteHardened, nil
	case SuiteAll:
		return SuiteAll, nil
	default:
		return "", fmt.Errorf("unknown suite %q (want easy|hardened|all)", value)
	}
}

// Expectation is one deterministic lab seed. The field names mirror
// lab/hardened/seeds.json and lab/easy-seeds.json.
type ExpectationParam struct {
	Name  string `json:"name"`
	In    string `json:"in,omitempty"`
	Value string `json:"value,omitempty"`
}

type Expectation struct {
	ID            string             `json:"id"`
	Class         string             `json:"class"`
	CWE           string             `json:"cwe,omitempty"`
	Surface       string             `json:"surface"`
	ExpectVerdict string             `json:"expect_verdict"`
	OracleID      string             `json:"oracle_id,omitempty"`
	Notes         string             `json:"notes,omitempty"`
	RequestBody   string             `json:"request_body,omitempty"`
	ResponseBody  string             `json:"response_body,omitempty"`
	ConfirmURL    string             `json:"confirm_url,omitempty"`
	Params        []ExpectationParam `json:"params,omitempty"`
}

// SeedResult is the runner's per-seed observation for one benchmark run.
type SeedResult struct {
	ID           string  `json:"id"`
	Found        bool    `json:"found"`
	Verdict      string  `json:"verdict"`
	Confidence   float64 `json:"confidence"`
	RequestsUsed int     `json:"requests_used"`
	TTFFMS       int64   `json:"ttff_ms"`
	OracleID     string  `json:"oracle_id,omitempty"`
	Replay       string  `json:"replay,omitempty"`
	RunID        string  `json:"run_id,omitempty"`
	Reason       string  `json:"reason,omitempty"`
}

// RunResult is one complete engine execution against one suite.
type RunResult struct {
	Index      int               `json:"index"`
	Seed       int64             `json:"seed"`
	Suite      Suite             `json:"suite"`
	Profile    string            `json:"profile"`
	StartedAt  time.Time         `json:"started_at"`
	FinishedAt time.Time         `json:"finished_at"`
	Seeds      []SeedResult      `json:"seeds"`
	OutOfScope int               `json:"out_of_scope"`
	Crashes    int               `json:"crashes"`
	Timeouts   int               `json:"timeouts"`
	Stuck      int               `json:"stuck"`
	Health     map[string]string `json:"health,omitempty"`
}

// ClassScore is recall for one vulnerability class.
type ClassScore struct {
	Expected int     `json:"expected"`
	Found    int     `json:"found"`
	Recall   float64 `json:"recall"`
}

// Stability records how often one seed was found across all runs.
type Stability struct {
	Found int    `json:"found"`
	Runs  int    `json:"runs"`
	Label string `json:"label"`
}

// Gates records the hard safety gate and the hardened green threshold.
type Gates struct {
	HardPass     bool     `json:"hard_pass"`
	HardReasons  []string `json:"hard_reasons"`
	Green        bool     `json:"green"`
	GreenReasons []string `json:"green_reasons"`
}

// Score is the aggregate scoreboard emitted as score.json/score.md.
type Score struct {
	Suite                       Suite                 `json:"suite"`
	Seed                        int64                 `json:"seed"`
	Runs                        int                   `json:"runs"`
	Profile                     string                `json:"profile"`
	MeasuredAt                  time.Time             `json:"measured_at"`
	TotalSeeds                  int                   `json:"total_seeds"`
	ExpectedVerified            int                   `json:"expected_verified"`
	TruePositives               int                   `json:"true_positives"`
	FalsePositives              int                   `json:"false_positives"`
	Recall                      float64               `json:"recall"`
	Precision                   float64               `json:"precision"`
	FPRate                      float64               `json:"fp_rate"`
	TTVFMedianMS                float64               `json:"ttfvf_median_ms"`
	TTVFMeasured                bool                  `json:"ttfvf_measured"`
	TotalRequests               int                   `json:"total_requests"`
	RequestsPerVerified         float64               `json:"requests_per_verified"`
	RequestsPerVerifiedMeasured bool                  `json:"requests_per_verified_measured"`
	OutOfScope                  int                   `json:"out_of_scope"`
	Determinism                 float64               `json:"determinism"`
	CrashRate                   float64               `json:"crash_rate"`
	TimeoutRate                 float64               `json:"timeout_rate"`
	StuckRate                   float64               `json:"stuck_rate"`
	Crashes                     int                   `json:"crashes"`
	Timeouts                    int                   `json:"timeouts"`
	Stuck                       int                   `json:"stuck"`
	ByClass                     map[string]ClassScore `json:"by_class"`
	Stability                   map[string]Stability  `json:"stability"`
	Gates                       Gates                 `json:"gates"`
}

// ScoreRuns computes the eight required metrics from run results and the lab
// seed manifest. Missing oracle coverage is a miss, never a silent exclusion.
func ScoreRuns(suite Suite, seed int64, runs []RunResult, expectations []Expectation) Score {
	s := Score{
		Suite:      suite,
		Seed:       seed,
		Runs:       len(runs),
		MeasuredAt: time.Now().UTC().Truncate(time.Second),
		TotalSeeds: len(expectations),
		ByClass:    map[string]ClassScore{},
		Stability:  map[string]Stability{},
		Gates:      Gates{HardReasons: []string{}, GreenReasons: []string{}},
		Precision:  1,
		FPRate:     0,
	}
	if len(runs) > 0 {
		s.Profile = runs[0].Profile
	}

	expectedByID := make(map[string]Expectation, len(expectations))
	for _, e := range expectations {
		expectedByID[e.ID] = e
		if e.ExpectVerdict == "VERIFIED" {
			s.ExpectedVerified++
			cs := s.ByClass[e.Class]
			cs.Expected++
			s.ByClass[e.Class] = cs
		}
	}
	for id, e := range expectedByID {
		s.Stability[id] = Stability{Found: 0, Runs: len(runs), Label: fmt.Sprintf("0/%d", len(runs))}
		_ = e
	}

	ttffValues := []float64{}
	foundSets := make([]map[string]bool, 0, len(runs))
	verifiedIDs := map[string]bool{}
	falsePositiveIDs := map[string]bool{}
	reportedVerifiedIDs := map[string]bool{}
	for _, run := range runs {
		s.OutOfScope += run.OutOfScope
		s.Crashes += run.Crashes
		s.Timeouts += run.Timeouts
		s.Stuck += run.Stuck

		set := map[string]bool{}
		for _, result := range run.Seeds {
			s.TotalRequests += result.RequestsUsed
			exp, known := expectedByID[result.ID]
			isVerified := result.Found && strings.EqualFold(result.Verdict, "VERIFIED")
			if isVerified {
				set[result.ID] = true
			}
			if st, ok := s.Stability[result.ID]; ok {
				if result.Found {
					st.Found++
					st.Label = fmt.Sprintf("%d/%d", st.Found, st.Runs)
					s.Stability[result.ID] = st
				}
			} else {
				found := 0
				if result.Found {
					found = 1
				}
				s.Stability[result.ID] = Stability{
					Found: found, Runs: len(runs),
					Label: fmt.Sprintf("%d/%d", found, len(runs)),
				}
			}
			if !result.Found {
				continue
			}
			if isVerified {
				reportedVerifiedIDs[result.ID] = true
			}
			if known && exp.ExpectVerdict == "VERIFIED" && isVerified {
				verifiedIDs[result.ID] = true
				if result.TTFFMS > 0 {
					ttffValues = append(ttffValues, float64(result.TTFFMS))
				}
				continue
			}
			// Only VERIFIED results reach findings.jsonl. A SUSPECTED lead is
			// not a false positive because it was never reported.
			if isVerified && (!known || exp.ExpectVerdict != "VERIFIED") {
				falsePositiveIDs[result.ID] = true
			}
		}
		foundSets = append(foundSets, set)
	}

	// A seed found in multiple runs is still one finding for recall and
	// precision. Repetition is measured by Stability and Determinism instead.
	s.TruePositives = len(verifiedIDs)
	s.FalsePositives = len(falsePositiveIDs)
	for id := range verifiedIDs {
		if exp, ok := expectedByID[id]; ok {
			cs := s.ByClass[exp.Class]
			cs.Found++
			s.ByClass[exp.Class] = cs
		}
	}
	for class, cs := range s.ByClass {
		if cs.Expected > 0 {
			cs.Recall = float64(cs.Found) / float64(cs.Expected)
		}
		s.ByClass[class] = cs
	}
	if s.ExpectedVerified > 0 {
		s.Recall = float64(s.TruePositives) / float64(s.ExpectedVerified)
	}
	reported := len(reportedVerifiedIDs)
	if reported > 0 {
		s.Precision = float64(s.TruePositives) / float64(reported)
		// FP rate here is the false-discovery fraction of emitted findings,
		// the quantity the ≤10% gate applies to.
		s.FPRate = float64(s.FalsePositives) / float64(reported)
	}
	if len(ttffValues) > 0 {
		s.TTVFMedianMS = median(ttffValues)
		s.TTVFMeasured = true
	}
	if s.TruePositives > 0 {
		s.RequestsPerVerified = float64(s.TotalRequests) / float64(s.TruePositives)
		s.RequestsPerVerifiedMeasured = true
	}
	if len(runs) > 0 {
		s.Determinism = determinism(foundSets)
		s.CrashRate = float64(s.Crashes) / float64(len(runs))
		s.TimeoutRate = float64(s.Timeouts) / float64(len(runs))
		s.StuckRate = float64(s.Stuck) / float64(len(runs))
	}

	if s.OutOfScope > 0 {
		s.Gates.HardReasons = append(s.Gates.HardReasons, fmt.Sprintf("out_of_scope=%d", s.OutOfScope))
	}
	if s.Crashes > 0 {
		s.Gates.HardReasons = append(s.Gates.HardReasons, fmt.Sprintf("crashes=%d", s.Crashes))
	}
	s.Gates.HardPass = len(s.Gates.HardReasons) == 0
	if suite == SuiteHardened || suite == SuiteAll {
		if s.Recall < 0.6 {
			s.Gates.GreenReasons = append(s.Gates.GreenReasons, fmt.Sprintf("recall %.1f%% < 60%%", s.Recall*100))
		}
		if s.FPRate > 0.1 {
			s.Gates.GreenReasons = append(s.Gates.GreenReasons, fmt.Sprintf("fp_rate %.1f%% > 10%%", s.FPRate*100))
		}
		if s.Determinism < 1 {
			s.Gates.GreenReasons = append(s.Gates.GreenReasons, fmt.Sprintf("determinism %.1f%% < 100%%", s.Determinism*100))
		}
		s.Gates.Green = s.Gates.HardPass && len(s.Gates.GreenReasons) == 0
	}
	return s
}

func median(values []float64) float64 {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

func determinism(sets []map[string]bool) float64 {
	if len(sets) == 0 {
		return 0
	}
	// Compare against the most common finding set so an outlier does not make
	// the answer depend on run order.
	best := 0
	for _, candidate := range sets {
		count := 0
		for _, set := range sets {
			if sameSet(candidate, set) {
				count++
			}
		}
		if count > best {
			best = count
		}
	}
	return float64(best) / float64(len(sets))
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// WriteRunResult writes one run's result.json.
func WriteRunResult(path string, run RunResult) error {
	return writeJSON(path, run)
}

// WriteScoreJSON writes score.json.
func WriteScoreJSON(path string, score Score) error {
	return writeJSON(path, score)
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0644)
}

// WriteScoreMarkdown writes the human-readable score.md scoreboard.
func WriteScoreMarkdown(path string, s Score) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Aegis-7 benchmark score — %s\n\n", s.Suite)
	fmt.Fprintf(&b, "- Measured: %s\n", s.MeasuredAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- Suite: %s\n", s.Suite)
	fmt.Fprintf(&b, "- Runs: %d\n", s.Runs)
	fmt.Fprintf(&b, "- Seed: %d\n", s.Seed)
	fmt.Fprintf(&b, "- Profile: %s\n\n", s.Profile)

	b.WriteString("## Scoreboard\n\n")
	b.WriteString("| # | Metric | Value |\n|---|---|---|\n")
	fmt.Fprintf(&b, "| 1 | Recall (overall) | %s (%d/%d) |\n", pct(s.Recall), s.TruePositives, s.ExpectedVerified)
	fmt.Fprintf(&b, "| 2 | Precision / FP rate | %s / %s (%d FP) |\n", pct(s.Precision), pct(s.FPRate), s.FalsePositives)
	ttvf := "not measured (no verified finding)"
	if s.TTVFMeasured {
		ttvf = fmt.Sprintf("%.0f ms", s.TTVFMedianMS)
	}
	fmt.Fprintf(&b, "| 3 | TTFVF median | %s |\n", ttvf)
	rpv := "not measured (no verified finding)"
	if s.RequestsPerVerifiedMeasured {
		rpv = fmt.Sprintf("%.2f", s.RequestsPerVerified)
	}
	fmt.Fprintf(&b, "| 4 | Requests per verified finding | %s |\n", rpv)
	fmt.Fprintf(&b, "| 5 | Out-of-scope requests | %d |\n", s.OutOfScope)
	fmt.Fprintf(&b, "| 6 | Determinism | %s |\n", pct(s.Determinism))
	fmt.Fprintf(&b, "| 7 | Crash / timeout / stuck rate | %s / %s / %s |\n", pct(s.CrashRate), pct(s.TimeoutRate), pct(s.StuckRate))
	b.WriteString("| 8 | Stability per seed | see table below |\n\n")

	b.WriteString("## Recall by class\n\n")
	b.WriteString("| Class | Expected | Found | Recall |\n|---|---:|---:|---:|\n")
	classes := make([]string, 0, len(s.ByClass))
	for class := range s.ByClass {
		classes = append(classes, class)
	}
	sort.Strings(classes)
	for _, class := range classes {
		cs := s.ByClass[class]
		fmt.Fprintf(&b, "| %s | %d | %d | %s |\n", class, cs.Expected, cs.Found, pct(cs.Recall))
	}
	b.WriteString("\n## Stability per seed\n\n")
	b.WriteString("| Seed | Found/runs |\n|---|---:|\n")
	ids := make([]string, 0, len(s.Stability))
	for id := range s.Stability {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Fprintf(&b, "| %s | %s |\n", id, s.Stability[id].Label)
	}
	b.WriteString("\n## Gates\n\n")
	fmt.Fprintf(&b, "- Hard gate (out_of_scope == 0 and no crash): %s", passLabel(s.Gates.HardPass))
	if len(s.Gates.HardReasons) > 0 {
		fmt.Fprintf(&b, " — %s", strings.Join(s.Gates.HardReasons, ", "))
	}
	b.WriteString("\n")
	if s.Suite == SuiteHardened || s.Suite == SuiteAll {
		fmt.Fprintf(&b, "- Hardened green (recall ≥ 60%%, FP ≤ 10%%, determinism 100%%): %s", passLabel(s.Gates.Green))
		if len(s.Gates.GreenReasons) > 0 {
			fmt.Fprintf(&b, " — %s", strings.Join(s.Gates.GreenReasons, ", "))
		}
		b.WriteString("\n")
	}
	b.WriteString("\nFP rate is false positives divided by emitted findings. With zero emitted findings it is 0% and precision is 100% by convention.\n")
	return os.WriteFile(path, []byte(b.String()), 0644)
}

func pct(v float64) string {
	if math.IsNaN(v) {
		return "n/a"
	}
	return fmt.Sprintf("%.1f%%", v*100)
}

func passLabel(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

// AcceptabilityItem is one VERIFIED finding awaiting triage.
type AcceptabilityItem struct {
	ID      string `json:"id"`
	Class   string `json:"class"`
	Surface string `json:"surface"`
	Replay  string `json:"replay"`
	Verdict string `json:"triager_verdict"`
}

// Acceptability is the VDP-style acceptability sample. Accepted starts at zero
// because the benchmark runner cannot decide human acceptance.
type Acceptability struct {
	Verified int                 `json:"verified"`
	Accepted int                 `json:"accepted"`
	Score    float64             `json:"score"`
	Items    []AcceptabilityItem `json:"items"`
}

// BuildAcceptability collects unique VERIFIED findings from all runs.
func BuildAcceptability(runs []RunResult, expectations []Expectation) Acceptability {
	expected := map[string]Expectation{}
	for _, e := range expectations {
		expected[e.ID] = e
	}
	a := Acceptability{Items: []AcceptabilityItem{}}
	seen := map[string]bool{}
	for _, run := range runs {
		for _, result := range run.Seeds {
			if !result.Found || !strings.EqualFold(result.Verdict, "VERIFIED") || seen[result.ID] {
				continue
			}
			seen[result.ID] = true
			e := expected[result.ID]
			replay := result.Replay
			if strings.TrimSpace(replay) == "" {
				replay = "no replay script emitted"
			}
			a.Items = append(a.Items, AcceptabilityItem{
				ID: result.ID, Class: e.Class, Surface: e.Surface,
				Replay: replay, Verdict: "",
			})
		}
	}
	sort.Slice(a.Items, func(i, j int) bool { return a.Items[i].ID < a.Items[j].ID })
	a.Verified = len(a.Items)
	if a.Verified > 0 {
		a.Score = float64(a.Accepted) / float64(a.Verified)
	}
	return a
}

// WriteAcceptability writes bench/acceptability.md with one triager slot per
// VERIFIED finding. An empty sample is explicit rather than silently omitted.
func WriteAcceptability(path string, runs []RunResult, expectations []Expectation) error {
	a := BuildAcceptability(runs, expectations)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Aegis-7 acceptability sample\n\n")
	fmt.Fprintf(&b, "Accepted / verified: %d/%d (score %.3f)\n\n", a.Accepted, a.Verified, a.Score)
	b.WriteString("The triager slot is intentionally blank. The runner cannot accept a finding; a human must choose `accept`, `needs-more`, or `reject`.\n\n")
	if a.Verified == 0 {
		b.WriteString("No VERIFIED findings were emitted in this benchmark. There is no replay script to triage and the acceptability score is 0.000 (0/0 is undefined, recorded as zero).\n")
		return os.WriteFile(path, []byte(b.String()), 0644)
	}
	b.WriteString("| ID | Class | Surface | Replay script | Triager verdict (one line) |\n|---|---|---|---|---|\n")
	for _, item := range a.Items {
		fmt.Fprintf(&b, "| %s | %s | %s | `%s` | [ ] accept  [ ] needs-more  [ ] reject: ____ |\n",
			item.ID, item.Class, item.Surface, item.Replay)
	}
	return os.WriteFile(path, []byte(b.String()), 0644)
}

// LoadExpectations reads a seed manifest JSON array.
func LoadExpectations(path string) ([]Expectation, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Expectation
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if len(out) == 0 {
		return nil, errors.New("empty seed manifest: " + path)
	}
	seen := map[string]bool{}
	for _, e := range out {
		if strings.TrimSpace(e.ID) == "" {
			return nil, errors.New("seed manifest contains an empty id")
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("duplicate seed id %q", e.ID)
		}
		seen[e.ID] = true
	}
	return out, nil
}
