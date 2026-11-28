package bench

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func expectations(ids ...string) []Expectation {
	out := make([]Expectation, 0, len(ids))
	for i, id := range ids {
		class := "bola"
		if i%2 == 1 {
			class = "sqli"
		}
		out = append(out, Expectation{
			ID: id, Class: class, CWE: "CWE-639", Surface: "GET /api/" + id,
			ExpectVerdict: "VERIFIED", OracleID: "oracle-" + class,
		})
	}
	return out
}

func result(id, verdict string, found bool, ttff int64, requests int) SeedResult {
	return SeedResult{ID: id, Found: found, Verdict: verdict, TTFFMS: ttff, RequestsUsed: requests}
}

func runsForExp(exp []Expectation, found func(run, seed int) bool) []RunResult {
	runs := []RunResult{}
	for r := 1; r <= 3; r++ {
		run := RunResult{Index: r, Seed: 1337, Suite: SuiteHardened, Profile: "safe"}
		for i, e := range exp {
			run.Seeds = append(run.Seeds, result(e.ID, "VERIFIED", found(r, i), 100, 5))
		}
		runs = append(runs, run)
	}
	return runs
}

func runsFor(found func(run, seed int) bool) []RunResult {
	return runsForExp(expectations("A", "B"), found)
}

func TestScoreRunsAllMisses(t *testing.T) {
	exp := expectations("A", "B")
	runs := runsFor(func(_, _ int) bool { return false })
	s := ScoreRuns(SuiteHardened, 1337, runs, exp)
	if s.Recall != 0 || s.TruePositives != 0 {
		t.Fatalf("recall=%f tp=%d, want 0", s.Recall, s.TruePositives)
	}
	if s.Precision != 1 || s.FPRate != 0 {
		t.Fatalf("precision=%f fp=%f, want 1/0", s.Precision, s.FPRate)
	}
	if s.Determinism != 1 {
		t.Fatalf("determinism=%f, want 1 for identical empty sets", s.Determinism)
	}
	if !s.Gates.HardPass || s.Gates.Green {
		t.Fatalf("gates=%+v, want hard pass and not green", s.Gates)
	}
	if s.TTVFMeasured || s.RequestsPerVerifiedMeasured {
		t.Fatal("TTVF/requests-per-verified must be unmeasured with no verified finding")
	}
	if s.Stability["A"].Label != "0/3" || s.Stability["B"].Label != "0/3" {
		t.Fatalf("stability=%+v", s.Stability)
	}
}

func TestScoreRunsMetricsAndHardGate(t *testing.T) {
	exp := expectations("A", "B")
	runs := runsFor(func(_, _ int) bool { return true })
	runs[0].Seeds = append(runs[0].Seeds, result("GHOST", "VERIFIED", true, 50, 1))
	runs[2].OutOfScope = 1
	runs[2].Crashes = 1
	runs[2].Timeouts = 1
	runs[2].Stuck = 1
	s := ScoreRuns(SuiteHardened, 1337, runs, exp)
	if s.Recall != 1 {
		t.Fatalf("recall=%f, want 1", s.Recall)
	}
	if s.TruePositives != 2 || s.FalsePositives != 1 {
		t.Fatalf("tp=%d fp=%d, want 2/1", s.TruePositives, s.FalsePositives)
	}
	wantPrecision := 2.0 / 3.0
	if diff := s.Precision - wantPrecision; diff > 0.0001 || diff < -0.0001 {
		t.Fatalf("precision=%f, want %f", s.Precision, wantPrecision)
	}
	if s.TTVFMedianMS != 100 {
		t.Fatalf("ttvf=%f, want 100", s.TTVFMedianMS)
	}
	if s.RequestsPerVerified != 31.0/2.0 {
		t.Fatalf("requests per verified=%f", s.RequestsPerVerified)
	}
	if s.Determinism != 2.0/3.0 {
		t.Fatalf("determinism=%f, want 2/3", s.Determinism)
	}
	if s.Gates.HardPass {
		t.Fatal("hard gate must fail with out-of-scope request and crash")
	}
	if s.CrashRate != 1.0/3.0 || s.TimeoutRate != 1.0/3.0 || s.StuckRate != 1.0/3.0 {
		t.Fatalf("rates crash=%f timeout=%f stuck=%f", s.CrashRate, s.TimeoutRate, s.StuckRate)
	}
}

func TestGreenThresholdRequiresRecallFPAndDeterminism(t *testing.T) {
	exp := expectations("A", "B", "C")
	runs := runsForExp(exp, func(_, seed int) bool { return seed < 2 })
	s := ScoreRuns(SuiteHardened, 1337, runs, exp)
	if s.Recall != 2.0/3.0 {
		t.Fatalf("recall=%f, want 2/3", s.Recall)
	}
	if s.Determinism != 1 {
		t.Fatalf("determinism=%f, want 1", s.Determinism)
	}
	if !s.Gates.Green {
		t.Fatalf("green gate should pass: %+v", s.Gates)
	}

	runs = runsForExp(exp, func(run, seed int) bool { return seed < 2 && run < 3 })
	s = ScoreRuns(SuiteHardened, 1337, runs, exp)
	if s.Determinism != 2.0/3.0 || s.Gates.Green {
		t.Fatalf("green must fail on determinism: det=%f gates=%+v", s.Determinism, s.Gates)
	}

	runs = runsForExp(exp, func(_, _ int) bool { return true })
	runs[0].Seeds = append(runs[0].Seeds, result("GHOST", "VERIFIED", true, 10, 1))
	s = ScoreRuns(SuiteHardened, 1337, runs, exp)
	if s.FPRate != 1.0/4.0 || s.Gates.Green {
		t.Fatalf("green must fail on fp_rate=%f gates=%+v", s.FPRate, s.Gates)
	}
}

func TestWritersAndAcceptability(t *testing.T) {
	dir := t.TempDir()
	exp := expectations("A")
	runs := runsFor(func(_, _ int) bool { return true })
	s := ScoreRuns(SuiteHardened, 1337, runs, exp)
	if err := WriteScoreJSON(filepath.Join(dir, "score.json"), s); err != nil {
		t.Fatal(err)
	}
	if err := WriteScoreMarkdown(filepath.Join(dir, "score.md"), s); err != nil {
		t.Fatal(err)
	}
	if err := WriteAcceptability(filepath.Join(dir, "acceptability.md"), runs, exp); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "score.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, want := range []string{"Recall (overall)", "Determinism", "Stability per seed", "Hard gate"} {
		if !strings.Contains(text, want) {
			t.Fatalf("score.md missing %q", want)
		}
	}
	a, err := os.ReadFile(filepath.Join(dir, "acceptability.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(a), "Triager verdict") || !strings.Contains(string(a), "score 0.000") {
		t.Fatalf("unexpected acceptability.md: %s", a)
	}
}

func TestLoadExpectationsRejectsDuplicates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seeds.json")
	body := `[{"id":"A","surface":"x","expect_verdict":"VERIFIED"},{"id":"A","surface":"y","expect_verdict":"VERIFIED"}]`
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExpectations(path); err == nil {
		t.Fatal("expected duplicate id error")
	}
}

func TestParseSuite(t *testing.T) {
	for input, want := range map[string]Suite{"easy": SuiteEasy, "HARDENED": SuiteHardened, " all ": SuiteAll} {
		got, err := ParseSuite(input)
		if err != nil || got != want {
			t.Fatalf("ParseSuite(%q)=%q,%v want %q", input, got, err, want)
		}
	}
	if _, err := ParseSuite("nope"); err == nil {
		t.Fatal("expected invalid suite error")
	}
}
