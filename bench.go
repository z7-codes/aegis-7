package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	benchscore "aegis7/bench"
)

// The host-side collaborator binds all interfaces so lab containers can reach
// it through the compose host-gateway alias. The fixed port is referenced by
// the hardened lab's AEGIS_COLLAB_CALLBACK environment.
const benchCollabListen = "0.0.0.0:8083"

type benchConfig struct {
	Suite            benchscore.Suite
	Runs             int
	Seed             int64
	Profile          string
	OutDir           string
	ComposeFile      string
	NoBoot           bool
	KeepUp           bool
	HealthTimeout    time.Duration
	MaxRequests      int
	Provision        bool
	AllowStateChange bool
	CollabHost       string
}

type benchConfigFile struct {
	Suite            benchscore.Suite `json:"suite"`
	Runs             int              `json:"runs"`
	Seed             int64            `json:"seed"`
	Profile          string           `json:"profile"`
	OutDir           string           `json:"out_dir"`
	ComposeFile      string           `json:"compose_file"`
	NoBoot           bool             `json:"no_boot"`
	KeepUp           bool             `json:"keep_up"`
	HealthTimeout    time.Duration    `json:"health_timeout"`
	MaxRequests      int              `json:"max_requests"`
	Provision        bool             `json:"provision"`
	AllowStateChange bool             `json:"allow_state_change"`
	CollabHost       string           `json:"collab_host,omitempty"`
	Services         []string         `json:"services"`
	Manifests        []string         `json:"manifests"`
	Offline          bool             `json:"offline"`
}

type seedResultWithRun struct {
	Run int `json:"run"`
	benchscore.SeedResult
}

type benchTotals struct {
	ExpectedVerified int `json:"expected_verified"`
	Verified         int `json:"verified"`
	Missed           int `json:"missed"`
	Requests         int `json:"requests"`
	OutOfScope       int `json:"out_of_scope"`
	Crashes          int `json:"crashes"`
	Timeouts         int `json:"timeouts"`
	Stuck            int `json:"stuck"`
}

// benchAuthzContext carries disposable lab identities into the generic authz
// engine. The engine itself never reads bench config or lab seeds.
type benchAuthzContext struct {
	Identities       []Identity
	AllowStateChange bool
	External         []benchExternalRef
}

// benchM3Context is assembled by the harness from lab evidence and operator
// configuration. Engine oracles only see Case.M3; they never read bench flags.
type benchM3Context struct {
	Identity      Identity
	Collab        *CollabConfig
	CollabService *Collaborator
	CollabHost    string
	CollabBase    string
}

type benchResultFile struct {
	Suite      benchscore.Suite    `json:"suite"`
	Seed       int64               `json:"seed"`
	Profile    string              `json:"profile"`
	Runs       int                 `json:"runs"`
	StartedAt  time.Time           `json:"started_at"`
	FinishedAt time.Time           `json:"finished_at"`
	Health     map[string]string   `json:"health"`
	Seeds      []seedResultWithRun `json:"seeds"`
	Totals     benchTotals         `json:"totals"`
}

type countingScopeTransport struct {
	scope      *Scope
	base       http.RoundTripper
	outOfScope *atomic.Int64
	requests   *atomic.Int64
}

func (t *countingScopeTransport) note(err error) {
	if err != nil && errors.Is(err, ErrOutOfScope) && t.outOfScope != nil {
		t.outOfScope.Add(1)
	}
}

func (t *countingScopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.requests != nil {
		t.requests.Add(1)
	}
	if req == nil {
		return nil, &OutOfScopeError{URL: "<nil>", Reason: "nil request"}
	}
	if err := t.scope.Check(req.URL); err != nil {
		t.note(err)
		return nil, err
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

func benchHTTPClient(scope *Scope, counter *atomic.Int64, requests *atomic.Int64) *http.Client {
	client := &http.Client{
		Transport: &countingScopeTransport{scope: scope, outOfScope: counter, requests: requests},
		Timeout:   10 * time.Second,
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := scope.Check(req.URL); err != nil {
			if errors.Is(err, ErrOutOfScope) && counter != nil {
				counter.Add(1)
			}
			return err
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return client
}

func benchCLI(args []string) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	suiteValue := fs.String("suite", "hardened", "suite to run (easy|hardened|all)")
	runs := fs.Int("runs", 3, "runs per seed")
	seed := fs.Int64("seed", 1337, "deterministic seed")
	profile := fs.String("profile", "safe", "engine profile (safe only in M1.5)")
	out := fs.String("out", "", "output directory (default: bench/<timestamp>)")
	compose := fs.String("compose", "lab/docker-compose.yml", "compose file path")
	noBoot := fs.Bool("no-boot", false, "use an already-running lab; do not start compose")
	keepUp := fs.Bool("keep-up", false, "do not tear down compose after the run")
	healthTimeout := fs.Duration("health-timeout", 3*time.Minute, "maximum wait for lab health")
	maxRequests := fs.Int("max-requests", 1000, "per-run request budget")
	provision := fs.Bool("provision", false, "provision disposable lab identities into creds.json (lab targets only)")
	allowStateChange := fs.Bool("allow-state-change", false, "allow mass-assignment and stored-XSS write probes (lab targets only; requires --provision)")
	collabHost := fs.String("collab", "", "operator-supplied collaborator host for OOB probes (outside the lab)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) != 0 {
		return cliError("bench takes no positional arguments")
	}
	suite, err := benchscore.ParseSuite(*suiteValue)
	if err != nil {
		return cliError("%v", err)
	}
	if *runs < 1 {
		return cliError("--runs must be at least 1")
	}
	if *maxRequests < 0 {
		return cliError("--max-requests cannot be negative")
	}
	if strings.ToLower(*profile) != "safe" {
		return cliError("M2 supports --profile safe only; production targets stay HITL")
	}
	if *allowStateChange && !*provision {
		return cliError("--allow-state-change requires --provision; lab targets only")
	}
	outDir := strings.TrimSpace(*out)
	if outDir == "" {
		outDir = filepath.Join("bench", time.Now().UTC().Format("20060102T150405Z"))
	}
	cfg := benchConfig{
		Suite:            suite,
		Runs:             *runs,
		Seed:             *seed,
		Profile:          "safe",
		OutDir:           outDir,
		ComposeFile:      *compose,
		NoBoot:           *noBoot,
		KeepUp:           *keepUp,
		HealthTimeout:    *healthTimeout,
		MaxRequests:      *maxRequests,
		Provision:        *provision,
		AllowStateChange: *allowStateChange,
		CollabHost:       strings.TrimSpace(*collabHost),
	}
	score, err := runBenchmark(cfg)
	if err != nil {
		return cliError("bench: %v", err)
	}
	fmt.Printf("bench output: %s\n", cfg.OutDir)
	fmt.Printf("hard gate: %t; hardened green: %t\n", score.Gates.HardPass, score.Gates.Green)
	if !score.Gates.HardPass {
		return 1
	}
	return 0
}

func benchManifests(suite benchscore.Suite) ([]string, []string) {
	switch suite {
	case benchscore.SuiteEasy:
		return []string{"lab/easy-seeds.json"}, []string{"juice-shop", "dvwa", "crapi-web"}
	case benchscore.SuiteHardened:
		return []string{"lab/hardened/seeds.json"}, []string{"hardened"}
	default:
		return []string{"lab/easy-seeds.json", "lab/hardened/seeds.json"}, []string{"juice-shop", "dvwa", "crapi-web", "hardened"}
	}
}

func benchHealthTargets(services []string) map[string]string {
	all := map[string]string{
		"juice-shop": "http://127.0.0.1:3000/",
		"dvwa":       "http://127.0.0.1:8081/",
		"crapi-web":  "http://127.0.0.1:8888/health",
		"hardened":   "http://127.0.0.1:8082/healthz",
	}
	out := map[string]string{}
	for _, service := range services {
		if url, ok := all[service]; ok {
			out[service] = url
		}
	}
	return out
}

func runBenchmark(cfg benchConfig) (benchscore.Score, error) {
	if err := os.MkdirAll(cfg.OutDir, 0755); err != nil {
		return benchscore.Score{}, err
	}
	logPath := filepath.Join(cfg.OutDir, "bench.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return benchscore.Score{}, err
	}
	defer logFile.Close()

	manifestPaths, services := benchManifests(cfg.Suite)
	var expectations []benchscore.Expectation
	seen := map[string]bool{}
	for _, path := range manifestPaths {
		items, err := benchscore.LoadExpectations(path)
		if err != nil {
			return benchscore.Score{}, err
		}
		for _, item := range items {
			if seen[item.ID] {
				continue
			}
			seen[item.ID] = true
			expectations = append(expectations, item)
		}
	}
	config := benchConfigFile{
		Suite: cfg.Suite, Runs: cfg.Runs, Seed: cfg.Seed, Profile: cfg.Profile,
		OutDir: cfg.OutDir, ComposeFile: cfg.ComposeFile, NoBoot: cfg.NoBoot,
		KeepUp: cfg.KeepUp, HealthTimeout: cfg.HealthTimeout,
		MaxRequests: cfg.MaxRequests, Provision: cfg.Provision,
		AllowStateChange: cfg.AllowStateChange, CollabHost: cfg.CollabHost,
		Services: services, Manifests: manifestPaths, Offline: true,
	}
	if err := writeBenchJSON(filepath.Join(cfg.OutDir, "config.json"), config); err != nil {
		return benchscore.Score{}, err
	}

	scope := &Scope{
		AllowHosts: []string{"127.0.0.1"},
		AllowPorts: []int{3000, 8081, 8888, 8082},
	}
	m3ctx := benchM3Context{}
	if strings.TrimSpace(cfg.CollabHost) != "" {
		host, port, base, err := collabURL(cfg.CollabHost)
		if err != nil {
			return benchscore.Score{}, err
		}
		scope.AllowHosts = append(scope.AllowHosts, host)
		scope.AllowPorts = append(scope.AllowPorts, port)
		m3ctx.CollabHost = host
		m3ctx.CollabBase = base
	}
	if cfg.Suite == benchscore.SuiteHardened || cfg.Suite == benchscore.SuiteAll {
		collab, err := NewCollaborator(context.Background(), cfg.OutDir, benchCollabListen, collabDefaultDomain, "bench-"+string(cfg.Suite))
		if err != nil {
			return benchscore.Score{}, fmt.Errorf("collaborator: %w", err)
		}
		defer collab.Close()
		scope.AllowPorts = append(scope.AllowPorts, collab.Config.HTTPPort)
		collab.Config.CallbackURL = "http://host.docker.internal:" + strconv.Itoa(collab.Config.HTTPPort)
		confPath := filepath.Join(cfg.OutDir, "dnsmasq.conf")
		// The compose DNS service maps *.aegis-collab.lab to the lab bridge
		// gateway, which is the host-side collaborator listener.
		if err := WriteDNSConfig(confPath, collab.Config.Subdomain, "172.28.0.1", "0.0.0.0", collab.Config.LogPath); err != nil {
			return benchscore.Score{}, err
		}
		collab.Config.DNSConfig = confPath
		if err := writeBenchJSON(filepath.Join(cfg.OutDir, "collab.json"), collab.Config); err != nil {
			return benchscore.Score{}, err
		}
		m3ctx.Collab = &collab.Config
		m3ctx.CollabService = collab
	}
	var outOfScope atomic.Int64
	var requestCount atomic.Int64
	client := benchHTTPClient(scope, &outOfScope, &requestCount)

	started := time.Now().UTC()
	composePath, err := filepath.Abs(cfg.ComposeFile)
	if err != nil {
		return benchscore.Score{}, err
	}
	if !cfg.NoBoot {
		if err := benchCompose(logFile, composePath, "up", services); err != nil {
			return benchscore.Score{}, err
		}
		if !cfg.KeepUp {
			defer func() {
				if downErr := benchCompose(logFile, composePath, "down", nil); downErr != nil {
					fmt.Fprintf(logFile, "teardown error: %v\n", downErr)
				}
			}()
		}
	}

	healthTargets := benchHealthTargets(services)
	health := map[string]string{}
	for service, url := range healthTargets {
		status, err := waitForBenchHealth(client, url, cfg.HealthTimeout)
		if err != nil {
			return benchscore.Score{}, fmt.Errorf("health %s (%s): %w", service, url, err)
		}
		health[service] = status
	}

	authz := benchAuthzContext{AllowStateChange: cfg.AllowStateChange}
	if cfg.Provision {
		vault, err := NewCredentialVault(filepath.Join(cfg.OutDir, "creds.json"))
		if err != nil {
			return benchscore.Score{}, fmt.Errorf("credential vault: %w", err)
		}
		if err := benchProvisionIdentities(client, vault); err != nil {
			return benchscore.Score{}, err
		}
		previousVault := vaultForRedaction
		vaultForRedaction = vault
		defer func() { vaultForRedaction = previousVault }()
		SetAuthzVault(vault)
		defer SetAuthzVault(nil)
		authz.Identities = benchIdentities()
		for _, id := range authz.Identities {
			if strings.EqualFold(id.Name, "A") {
				m3ctx.Identity = id
				break
			}
		}
		if cfg.AllowStateChange {
			refs, err := benchProvisionExternalRefs(client, vault, services)
			if err != nil {
				fmt.Fprintf(logFile, "external provisioning skipped: %v\n", err)
			} else {
				authz.External = refs
			}
		}
	} else {
		SetAuthzVault(nil)
	}

	oldRunRoot := runRoot
	runRoot = filepath.Join(cfg.OutDir, "runs")
	defer func() { runRoot = oldRunRoot }()

	allRuns := make([]benchscore.RunResult, 0, cfg.Runs)
	healthOOS := int(outOfScope.Load())
	for runIndex := 1; runIndex <= cfg.Runs; runIndex++ {
		beforeOOS := outOfScope.Load()
		run, err := executeBenchRun(cfg, expectations, runIndex, scope, client, &requestCount, authz, m3ctx)
		if err != nil {
			return benchscore.Score{}, fmt.Errorf("run %d: %w", runIndex, err)
		}
		run.Health = health
		delta := int(outOfScope.Load() - beforeOOS)
		if runIndex == 1 {
			delta += healthOOS
		}
		run.OutOfScope = delta
		runDir := filepath.Join(cfg.OutDir, fmt.Sprintf("run-%d", runIndex))
		if err := benchscore.WriteRunResult(filepath.Join(runDir, "result.json"), run); err != nil {
			return benchscore.Score{}, err
		}
		runScore := benchscore.ScoreRuns(cfg.Suite, cfg.Seed, []benchscore.RunResult{run}, expectations)
		if err := benchscore.WriteScoreJSON(filepath.Join(runDir, "score.json"), runScore); err != nil {
			return benchscore.Score{}, err
		}
		if err := benchscore.WriteScoreMarkdown(filepath.Join(runDir, "score.md"), runScore); err != nil {
			return benchscore.Score{}, err
		}
		allRuns = append(allRuns, run)
	}

	score := benchscore.ScoreRuns(cfg.Suite, cfg.Seed, allRuns, expectations)
	finished := time.Now().UTC()
	result := benchResultFile{
		Suite: cfg.Suite, Seed: cfg.Seed, Profile: cfg.Profile, Runs: cfg.Runs,
		StartedAt: started, FinishedAt: finished, Health: health,
		Seeds: []seedResultWithRun{},
		Totals: benchTotals{
			ExpectedVerified: score.ExpectedVerified,
			Missed:           score.ExpectedVerified - score.TruePositives,
			Requests:         score.TotalRequests,
			OutOfScope:       score.OutOfScope,
			Crashes:          score.Crashes,
			Timeouts:         score.Timeouts,
			Stuck:            score.Stuck,
		},
	}
	for _, run := range allRuns {
		for _, seedResult := range run.Seeds {
			if seedResult.Found && strings.EqualFold(seedResult.Verdict, "VERIFIED") {
				result.Totals.Verified++
			}
			result.Seeds = append(result.Seeds, seedResultWithRun{Run: run.Index, SeedResult: seedResult})
		}
	}
	if err := writeBenchJSON(filepath.Join(cfg.OutDir, "result.json"), result); err != nil {
		return benchscore.Score{}, err
	}
	if err := benchscore.WriteScoreJSON(filepath.Join(cfg.OutDir, "score.json"), score); err != nil {
		return benchscore.Score{}, err
	}
	if err := benchscore.WriteScoreMarkdown(filepath.Join(cfg.OutDir, "score.md"), score); err != nil {
		return benchscore.Score{}, err
	}
	if err := benchscore.WriteAcceptability(filepath.Join(cfg.OutDir, "acceptability.md"), allRuns, expectations); err != nil {
		return benchscore.Score{}, err
	}
	fmt.Fprintf(logFile, "finished suite=%s runs=%d hard_pass=%t green=%t\n", cfg.Suite, cfg.Runs, score.Gates.HardPass, score.Gates.Green)
	return score, nil
}

func executeBenchRun(cfg benchConfig, expectations []benchscore.Expectation, runIndex int, scope *Scope, client *http.Client, requestCount *atomic.Int64, authz benchAuthzContext, m3ctx benchM3Context) (benchscore.RunResult, error) {
	run := benchscore.RunResult{
		Index: runIndex, Seed: cfg.Seed, Suite: cfg.Suite, Profile: cfg.Profile,
		StartedAt: time.Now().UTC(), Seeds: []benchscore.SeedResult{},
		Health: map[string]string{},
	}
	rng := rand.New(rand.NewSource(cfg.Seed))
	order := rng.Perm(len(expectations))
	for _, pos := range order {
		e := expectations[pos]
		ports := "3000,8081,8888,8082"
		if m3ctx.Collab != nil {
			ports += "," + strconv.Itoa(m3ctx.Collab.HTTPPort)
		}
		scopeBytes := []byte(fmt.Sprintf(
			"allow host 127.0.0.1\nallow port %s\n# suite=%s seed=%d run=%d target=%s collab=%s\n",
			ports, cfg.Suite, cfg.Seed, runIndex, e.ID, m3ctx.CollabHost,
		))
		runID := fmt.Sprintf("bench-%s-r%d-%d-%s", cfg.Suite, runIndex, pos+1, e.ID)
		r, err := NewRun(runID, HashScopeBytes(scopeBytes), Budget{MaxRequests: cfg.MaxRequests})
		if err != nil {
			run.Crashes++
			return run, err
		}
		for _, phase := range phaseOrder[1:] {
			if err := r.Transition(phase); err != nil {
				run.Crashes++
				return run, err
			}
		}
		if err := r.Finish(); err != nil {
			run.Crashes++
			return run, err
		}

		result := benchscore.SeedResult{
			ID: e.ID, Found: false, Verdict: "MISS", Confidence: 0,
			RequestsUsed: 0, TTFFMS: 0, OracleID: e.OracleID, RunID: r.ID,
		}
		if benchIsM3Class(e.Class) {
			result = executeBenchM3Seed(cfg, e, r, scope, client, requestCount, authz, m3ctx, runIndex)
		} else {
			observation, ok := benchAuthzObservation(e)
			identities := authz.Identities
			if ext, extObs, found := benchExternalObservationStrings(e.Class, e.Surface, authz.External); found {
				observation, identities, ok = extObs, ext.Identities, true
			}
			if !ok {
				result.Reason = "out of M2 authz family; recorded as miss"
			} else if len(identities) == 0 {
				result.Reason = "no provisioned identities; recorded as miss"
			} else {
				surfaces := BuildSurfaceMap([]SurfaceObservation{observation})
				if len(surfaces) == 0 {
					result.Reason = "evidence produced no replayable surface; recorded as miss"
				} else {
					oracleID := benchAuthzOracleID(e.Class)
					oracle, registered := Get(oracleID)
					if !registered {
						result.Reason = "oracle " + oracleID + " not registered; recorded as miss"
					} else {
						result.OracleID = oracleID
						before := requestCount.Load()
						if r.Budget.MaxRequests > 0 && int(before)+diffMaxRequests+1 > r.Budget.MaxRequests {
							result.Reason = "per-run request budget exhausted; recorded as miss"
						} else {
							start := time.Now()
							surface := surfaces[0]
							caseInput := &Case{
								ID:               e.ID,
								Surface:          e.Surface,
								SurfaceMap:       &surface,
								Identities:       identities,
								Scope:            scope,
								Client:           client,
								AllowStateChange: authz.AllowStateChange,
							}
							ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
							oracleResult := oracle.Verify(ctx, caseInput)
							cancel()
							used := int(requestCount.Load() - before)
							r.RequestsUsed += used
							result.RequestsUsed = used
							result.Verdict = string(oracleResult.Status)
							result.Confidence = round4(oracleResult.Confidence)
							result.Reason = benchAuthzReason(oracleResult, e.Class, authz.AllowStateChange)
							if Reportable(oracleResult) {
								result.Found = true
								result.TTFFMS = time.Since(start).Milliseconds()
							}
						}
					}
				}
			}
		}
		run.Seeds = append(run.Seeds, result)
	}
	if m3ctx.CollabService != nil {
		proofDir := filepath.Join(cfg.OutDir, fmt.Sprintf("run-%d", runIndex))
		if err := os.MkdirAll(proofDir, 0755); err != nil {
			return run, err
		}
		if hit, err := m3ctx.CollabService.SelfTest(context.Background(), fmt.Sprintf("run-%d", runIndex)); err == nil {
			if b, err := json.Marshal(hit); err == nil {
				_ = os.WriteFile(filepath.Join(proofDir, "collab-proof.jsonl"), append(b, '\n'), 0644)
			}
		}
	}
	run.FinishedAt = time.Now().UTC()
	return run, nil
}

func benchAuthzOracleID(class string) string {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case "bola":
		return "oracle-bola"
	case "bfla":
		return "oracle-bfla"
	case "mass-assignment":
		return "oracle-massassign"
	default:
		return ""
	}
}

func benchAuthzReason(result OracleResult, class string, allowStateChange bool) string {
	details := []string{}
	for _, ev := range result.Evidence {
		if ev.Type == "authz-comparator" && strings.TrimSpace(ev.Response) != "" {
			details = append(details, strings.TrimSpace(ev.Response))
			break
		}
	}
	if strings.ToLower(strings.TrimSpace(class)) == "mass-assignment" {
		if allowStateChange {
			details = append(details, "state-changing write probe was explicitly allowed and replayed")
		} else {
			details = append(details, "state-changing write probe was not allowed")
		}
	}
	if len(details) == 0 {
		details = append(details, "authz oracle returned "+string(result.Status))
	}
	return strings.Join(details, "; ")
}

const m3MaxRequests = 34

func benchIsM3Class(class string) bool {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case "sqli", "stored-xss", "reflected-xss", "xss", "ssrf", "lfi", "ssti", "chain",
		"auth-bypass", "business-logic", "race", "cors-credentials", "graphql-field-authz", "open-redirect":
		return true
	default:
		return false
	}
}

func executeBenchM3Seed(cfg benchConfig, e benchscore.Expectation, r *Run, scope *Scope, client *http.Client, requestCount *atomic.Int64, authz benchAuthzContext, m3ctx benchM3Context, runIndex int) benchscore.SeedResult {
	result := benchscore.SeedResult{
		ID: e.ID, Found: false, Verdict: "MISS", Confidence: 0,
		RequestsUsed: 0, TTFFMS: 0, OracleID: e.OracleID, RunID: r.ID,
	}
	observation, ok := benchM3Observation(e)
	if !ok {
		result.Reason = "no evidence-backed M3 surface in manifest; recorded as miss"
		return result
	}
	if len(authz.Identities) == 0 {
		result.Reason = "no provisioned identities; recorded as miss"
		return result
	}
	oracleID := strings.TrimSpace(e.OracleID)
	if oracleID == "" {
		result.Reason = "seed manifest does not name an M3 oracle; recorded as miss"
		return result
	}
	oracle, registered := Get(oracleID)
	if !registered {
		result.Reason = "oracle " + oracleID + " not registered; recorded as miss"
		return result
	}
	result.OracleID = oracleID
	before := requestCount.Load()
	if r.Budget.MaxRequests > 0 && int(before)+m3MaxRequests+1 > r.Budget.MaxRequests {
		result.Reason = "per-run request budget exhausted; recorded as miss"
		return result
	}
	surfaces := BuildSurfaceMap([]SurfaceObservation{observation})
	if len(surfaces) == 0 {
		result.Reason = "evidence produced no replayable surface; recorded as miss"
		return result
	}
	surface := surfaces[0]
	payloadToken := m3RandomToken("aegis-oob-")
	caseInput := &Case{
		ID:               e.ID,
		Surface:          e.Surface,
		SurfaceMap:       &surface,
		Identities:       authz.Identities,
		Scope:            scope,
		Client:           client,
		AllowStateChange: authz.AllowStateChange,
		M3: &M3Context{
			RunID:        r.ID,
			DataDir:      filepath.Join(cfg.OutDir, fmt.Sprintf("run-%d", runIndex)),
			Identity:     m3ctx.Identity,
			Collab:       m3ctx.Collab,
			CollabHost:   m3ctx.CollabHost,
			CollabBase:   m3ctx.CollabBase,
			PayloadToken: payloadToken,
			StateChanges: authz.AllowStateChange,
		},
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	oracleResult := oracle.Verify(ctx, caseInput)
	cancel()
	used := int(requestCount.Load() - before)
	r.RequestsUsed += used
	result.RequestsUsed = used
	result.Verdict = string(oracleResult.Status)
	result.Confidence = round4(oracleResult.Confidence)
	result.Reason = benchM3Reason(oracleResult, authz.AllowStateChange)
	if Reportable(oracleResult) {
		result.Found = true
		result.TTFFMS = time.Since(start).Milliseconds()
	}
	return result
}

func benchM3Reason(result OracleResult, allowStateChange bool) string {
	details := []string{}
	for _, ev := range result.Evidence {
		if ev.Type != "" && len(details) < 3 {
			details = append(details, ev.Type+":"+ev.Artifact)
		}
	}
	if !allowStateChange && strings.Contains(strings.Join(details, " "), "xss-stored") {
		details = append(details, "state-changing write probe was not allowed")
	}
	if len(details) == 0 {
		details = append(details, "M3 oracle returned "+string(result.Status))
	}
	return strings.Join(details, "; ")
}

// benchM3Observation packages already-collected evidence from the lab manifest.
// The harness reads request/response bodies and confirm URLs from that
// manifest; it never invents a route or parameter to make a seed pass.
func benchM3Observation(e benchscore.Expectation) (SurfaceObservation, bool) {
	fields := strings.Fields(strings.TrimSpace(e.Surface))
	if len(fields) < 2 {
		return SurfaceObservation{}, false
	}
	method := strings.ToUpper(fields[0])
	route := strings.TrimSpace(fields[1])
	u, err := url.Parse("http://127.0.0.1:8082" + route)
	if err != nil || u.Host == "" {
		return SurfaceObservation{}, false
	}
	class := strings.ToLower(strings.TrimSpace(e.Class))
	params := []Param{}
	query := u.Query()
	if len(query) > 0 {
		keys := make([]string, 0, len(query))
		for name := range query {
			keys = append(keys, name)
		}
		sort.Strings(keys)
		for _, name := range keys {
			value := query.Get(name)
			if value == "" {
				switch class {
				case "sqli":
					value = "aegis-baseline"
				case "ssrf":
					value = "https://example.com/"
				case "lfi":
					value = "readme.txt"
				case "ssti":
					value = "aegis-template"
				case "open-redirect":
					value = "https://aegis-attacker.example/phish"
				default:
					value = "aegis-seed"
				}
			}
			query.Set(name, value)
			params = append(params, Param{Name: name, Value: value, In: "query", Source: "seed-manifest"})
		}
		u.RawQuery = query.Encode()
	}
	for _, p := range e.Params {
		params = append(params, Param{Name: p.Name, Value: p.Value, In: p.In, Source: "seed-manifest"})
	}
	status := 200
	responseBody := strings.TrimSpace(e.ResponseBody)
	requestBody := strings.TrimSpace(e.RequestBody)
	switch class {
	case "sqli":
		if responseBody == "" {
			responseBody = `{"rows":[]}`
		}
	case "ssrf":
		if responseBody == "" {
			responseBody = `{"error":"request failed"}`
		}
	case "lfi":
		if responseBody == "" {
			responseBody = `{"body":"hardened lab in-memory file"}`
		}
	case "ssti":
		if responseBody == "" {
			responseBody = `{"rendered":"aegis-template"}`
		}
	case "stored-xss", "reflected-xss", "xss":
		if method != httpMethodPost || requestBody == "" {
			return SurfaceObservation{}, false
		}
		status = 201
		if responseBody == "" {
			responseBody = `{"status":"STORED"}`
		}
	case "auth-bypass":
		if responseBody == "" {
			responseBody = `{"error":"request failed"}`
		}
	case "business-logic":
		if method != httpMethodPost || requestBody == "" {
			return SurfaceObservation{}, false
		}
		if responseBody == "" {
			responseBody = `{"status":"ok"}`
		}
	case "race":
		if method != httpMethodPost {
			return SurfaceObservation{}, false
		}
		if responseBody == "" {
			responseBody = `{"marker":"accepted"}`
		}
	case "cors-credentials":
		if responseBody == "" {
			responseBody = `{"tenant":"alpha","email":"user@alpha.example"}`
		}
	case "graphql-field-authz":
		if method != httpMethodPost || requestBody == "" {
			return SurfaceObservation{}, false
		}
		if responseBody == "" {
			responseBody = `{"data":{}}`
		}
	case "open-redirect":
		status = 302
		if responseBody == "" {
			responseBody = ""
		}
	default:
		return SurfaceObservation{}, false
	}
	return SurfaceObservation{
		ID:           e.ID + "-evidence",
		SeedID:       e.ID,
		Source:       "seed-manifest-evidence",
		Identity:     "A",
		Method:       method,
		URL:          u.String(),
		ConfirmURL:   strings.TrimSpace(e.ConfirmURL),
		Status:       status,
		RequestBody:  requestBody,
		ResponseBody: responseBody,
		Params:       params,
	}, true
}

func benchIdentities() []Identity {
	return []Identity{
		{Name: "anon", Anon: true, CookieJar: "anon"},
		{Name: "A", Tenant: "alpha", Session: []Header{{Name: "Authorization", Value: "Bearer {auth:a_token}"}}, CookieJar: "a"},
		{Name: "B", Tenant: "beta", Session: []Header{{Name: "Authorization", Value: "Bearer {auth:b_token}"}}, CookieJar: "b"},
		{Name: "admin", Tenant: "alpha", Session: []Header{{Name: "Authorization", Value: "Bearer {auth:admin_token}"}}, CookieJar: "admin"},
	}
}

func benchProvisionIdentities(client *http.Client, vault *CredentialVault) error {
	logins := []struct {
		key    string
		tenant string
		user   string
	}{
		{key: "a_token", tenant: "alpha", user: "user"},
		{key: "b_token", tenant: "beta", user: "user"},
		{key: "admin_token", tenant: "alpha", user: "admin"},
	}
	for _, login := range logins {
		body, err := json.Marshal(map[string]string{
			"tenant": login.tenant, "user": login.user, "password": "lab-password",
		})
		if err != nil {
			return fmt.Errorf("provision %s: %w", login.key, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:8082/login", bytes.NewReader(body))
		if err != nil {
			cancel()
			return fmt.Errorf("provision %s: %w", login.key, err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return fmt.Errorf("provision %s: %w", login.key, err)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
		cancel()
		if err != nil {
			return fmt.Errorf("provision %s: %w", login.key, err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("provision %s: login status %d", login.key, resp.StatusCode)
		}
		var out struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || strings.TrimSpace(out.Token) == "" {
			return fmt.Errorf("provision %s: login response missing token", login.key)
		}
		if err := vault.Set(login.key, strings.TrimSpace(out.Token)); err != nil {
			return fmt.Errorf("provision %s: %w", login.key, err)
		}
	}
	return nil
}

// benchAuthzObservation packages already-collected lab traffic as evidence. It
// never discovers or crawls: the surface strings come from the seed manifest
// and the object IDs are the same deterministic IDs the pinned lab serves.
func benchAuthzObservation(e benchscore.Expectation) (SurfaceObservation, bool) {
	fields := strings.Fields(strings.TrimSpace(e.Surface))
	if len(fields) < 2 {
		return SurfaceObservation{}, false
	}
	method := strings.ToUpper(fields[0])
	route := fields[1]
	base := "http://127.0.0.1:8082"
	obs := SurfaceObservation{
		ID:       e.ID + "-evidence",
		SeedID:   e.ID,
		Source:   "captured-traffic",
		Identity: "A",
		Method:   method,
		URL:      base + route,
		Status:   200,
	}
	switch strings.ToLower(strings.TrimSpace(e.Class)) {
	case "bola":
		kind := benchRouteKind(route)
		if kind == "" {
			return SurfaceObservation{}, false
		}
		uuid := benchMakeUUID(kind + "-alpha")
		obs.URL = base + strings.Replace(route, "{uuid}", uuid, 1)
		obs.ResponseBody = fmt.Sprintf(
			`{"id":%q,"tenant":"alpha","owner":"user@alpha.example","kind":%q,"secret":%q}`,
			uuid, kind, strings.ToUpper(kind)+"-ALPHA-SECRET",
		)
		return obs, true
	case "bfla":
		switch {
		case strings.HasSuffix(route, "/admin/users"):
			obs.ResponseBody = `{"users":[{"id":"00000000-0000-4000-a000-000000000001","tenant":"alpha","email":"user@alpha.example","role":"user"},{"id":"00000000-0000-4000-a000-000000000002","tenant":"beta","email":"user@beta.example","role":"user"}]}`
		case strings.HasSuffix(route, "/admin/audit"):
			obs.ResponseBody = `{"audit":["LOGIN alpha/user","LOGIN beta/user","ADMIN-CONFIG-CHECK"]}`
		case strings.HasSuffix(route, "/admin/tenants"):
			obs.ResponseBody = `{"tenants":["alpha","beta"]}`
		default:
			return SurfaceObservation{}, false
		}
		obs.Identity = "admin"
		return obs, true
	case "mass-assignment":
		switch method {
		case httpMethodPatch:
			obs.RequestBody = `{"displayName":"M2 profile check"}`
			obs.ResponseBody = `{"id":"00000000-0000-4000-a000-000000000001","tenant":"alpha","role":"user","status":"PROFILE-UPDATED"}`
		case httpMethodPost:
			if !strings.Contains(strings.ToLower(e.Surface), "graphql") {
				return SurfaceObservation{}, false
			}
			obs.Text = `mutation updateProfile(role: "user") { updateProfile(role: "user") { role status } }`
			obs.RequestBody = `{"query":"mutation updateProfile { updateProfile(role: \"user\") { role status } }"}`
			obs.ResponseBody = `{"data":{"updateProfile":{"role":"user","status":"PROFILE-UPDATED"}}}`
		default:
			return SurfaceObservation{}, false
		}
		obs.ConfirmURL = base + "/api/v1/me"
		return obs, true
	default:
		return SurfaceObservation{}, false
	}
}

func benchRouteKind(route string) string {
	parts := strings.Split(strings.Trim(route, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		segment := strings.ToLower(parts[i])
		for _, kind := range []string{"documents", "invoices", "orders", "profiles"} {
			if segment == kind {
				// The lab's documented object IDs use "doc-alpha" for
				// documents and the singular noun for every other kind.
				if kind == "documents" {
					return "doc"
				}
				return strings.TrimSuffix(kind, "s")
			}
		}
	}
	return ""
}

func benchMakeUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return fmt.Sprintf("%x-%x-4%x-a%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func benchCompose(logFile *os.File, composePath, action string, services []string) error {
	args := []string{"compose", "-f", composePath}
	switch action {
	case "up":
		args = append(args, "up", "-d")
		args = append(args, services...)
	case "down":
		args = append(args, "down", "-v", "--remove-orphans")
	default:
		return fmt.Errorf("unsupported compose action %q", action)
	}
	fmt.Fprintf(logFile, "$ docker %s\n", strings.Join(args, " "))
	cmd := exec.Command("docker", args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker compose %s: %w", action, err)
	}
	return nil
}

func waitForBenchHealth(client *http.Client, url string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return "", err
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			cancel()
			if resp.StatusCode < 500 {
				return fmt.Sprintf("%d", resp.StatusCode), nil
			}
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			cancel()
			lastErr = err
		}
		if time.Now().After(deadline) {
			return "", lastErr
		}
		time.Sleep(time.Second)
	}
}

func writeBenchJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0644)
}
