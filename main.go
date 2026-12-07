package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

//go:embed static
var staticFS embed.FS

//go:embed brand.json
var brandJSON []byte

//go:embed programs
var programsFS embed.FS

// version is injected with -ldflags "-X main.version=x.y.z" by the Makefile.
var version = "dev"

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func loadBrand() Brand {
	var b Brand
	if err := json.Unmarshal(brandJSON, &b); err != nil {
		panic(err)
	}
	return b
}

func staticHandler() http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	index, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(index)
			return
		}
		f, err := sub.Open(strings.TrimPrefix(r.URL.Path, "/"))
		if err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		// SPA fallback.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(index)
	})
}

func isM1Command(s string) bool {
	switch s {
	case "run", "resume", "stop", "status", "bench", "collab", "convergence", "combo", "autopilot", "doctor", "version":
		return true
	default:
		return false
	}
}

func cliError(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "aegis-7: "+format+"\n", args...)
	return 2
}

func printCursor(r *Run) {
	if len(r.Cursor) == 0 {
		fmt.Printf("cursor: {}\n")
		return
	}
	keys := make([]string, 0, len(r.Cursor))
	for k := range r.Cursor {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, r.Cursor[k]))
	}
	fmt.Printf("cursor: %s\n", strings.Join(parts, " "))
}

func printRunStatus(r *Run) error {
	store, err := NewFindingsStore(r)
	if err != nil {
		return err
	}
	findings, leads, err := store.Counts()
	if err != nil {
		return err
	}
	limit := r.Budget.MaxRequests
	if limit <= 0 {
		limit = -1
	}
	fmt.Printf("id: %s\n", r.ID)
	fmt.Printf("phase: %s\n", r.Phase)
	fmt.Printf("requests: %d/%d\n", r.RequestsUsed, limit)
	fmt.Printf("verified: %d\n", findings)
	fmt.Printf("leads: %d\n", leads)
	fmt.Printf("stopped: %t\n", r.Stopped)
	printCursor(r)
	return nil
}

func versionValue(brand Brand) string {
	v := version
	if v == "dev" && brand.Version != "" {
		v = brand.Version
	}
	return v
}

func doctorReport(dataPath string) map[string]any {
	brand := loadBrand()
	report := map[string]any{
		"ok":      true,
		"name":    brand.Name,
		"version": versionValue(brand),
		"checks":  []map[string]any{},
	}
	checks := []map[string]any{}
	add := func(name string, ok bool, detail string) {
		checks = append(checks, map[string]any{"name": name, "ok": ok, "detail": detail})
		if !ok {
			report["ok"] = false
		}
	}
	add("go_runtime", true, runtime.Version())
	add("platform", true, runtime.GOOS+"/"+runtime.GOARCH)
	if abs, err := filepath.Abs(dataPath); err == nil {
		add("state_path", true, abs)
	} else {
		add("state_path", false, err.Error())
	}
	if err := os.MkdirAll(filepath.Dir(dataPath), 0o700); err != nil {
		add("state_dir_writable", false, err.Error())
	} else {
		add("state_dir_writable", true, filepath.Dir(dataPath))
	}
	if st, err := os.Stat(dataPath); err == nil {
		add("state_file", true, fmt.Sprintf("%d bytes", st.Size()))
	} else if os.IsNotExist(err) {
		add("state_file", true, "not created yet (will be created on start)")
	} else {
		add("state_file", false, err.Error())
	}
	authPath := strings.TrimSuffix(dataPath, filepath.Ext(dataPath)) + ".auth.json"
	if st, err := os.Stat(authPath); err == nil {
		mode := st.Mode().Perm()
		add("vault_file", mode&0o077 == 0, fmt.Sprintf("%s mode=%04o", authPath, mode))
	} else if os.IsNotExist(err) {
		add("vault_file", true, "not created yet")
	} else {
		add("vault_file", false, err.Error())
	}
	tools := defaultTools()
	classes := classifyTools(tools)
	found := len(tools) - classes.Missing
	add("tools_detected", classes.Missing == 0, fmt.Sprintf("%d/%d", found, len(tools)))
	add("tools_native", true, fmt.Sprintf("%d", classes.Native))
	add("tools_shim", true, fmt.Sprintf("%d", classes.Shim))
	add("tools_missing", classes.Missing == 0, fmt.Sprintf("%d", classes.Missing))
	report["checks"] = checks
	report["toolsDetected"] = found
	report["toolsTotal"] = len(tools)
	report["toolsNative"] = classes.Native
	report["toolsShim"] = classes.Shim
	report["toolsMissing"] = classes.Missing
	report["binariesNative"] = classes.BinariesNative
	report["binariesShim"] = classes.BinariesShim
	report["binariesMissing"] = classes.BinariesMissing
	report["tools"] = classes.Tools
	return report
}

func runCLI(args []string) int {
	if len(args) == 0 {
		return cliError("missing subcommand (run|resume|stop|status|bench|collab|convergence|combo|doctor|version)")
	}
	cmd := args[0]
	if cmd == "version" {
		brand := loadBrand()
		fmt.Printf("%s %s\n", brand.Name, versionValue(brand))
		return 0
	}
	if cmd == "doctor" {
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		dataPath := fs.String("data", "data/state.json", "state file path")
		jsonOut := fs.Bool("json", false, "emit JSON")
		listTools := fs.Bool("tools", false, "list every tool classification")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		rep := doctorReport(*dataPath)
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			fmt.Printf("%s %s doctor\n", rep["name"], rep["version"])
			for _, c := range rep["checks"].([]map[string]any) {
				mark := "PASS"
				if !c["ok"].(bool) {
					mark = "FAIL"
				}
				fmt.Printf("[%s] %-18s %s\n", mark, c["name"], c["detail"])
			}
			fmt.Printf("\nclassification: native=%d shim=%d missing=%d (by adapter)\n", rep["toolsNative"], rep["toolsShim"], rep["toolsMissing"])
			fmt.Printf("unique binaries: native=%d shim=%d missing=%d\n", rep["binariesNative"], rep["binariesShim"], rep["binariesMissing"])
			tools, _ := rep["tools"].([]toolClass)
			var shims, missing []toolClass
			for _, t := range tools {
				switch t.Kind {
				case "shim":
					shims = append(shims, t)
				case "missing":
					missing = append(missing, t)
				}
			}
			if len(shims) > 0 {
				fmt.Printf("\nshims (%d):\n", len(shims))
				for _, t := range shims {
					fmt.Printf("  %-28s %-12s %s\n", t.Name, t.Binary, t.Reason)
				}
			}
			if len(missing) > 0 {
				fmt.Printf("\nmissing (%d):\n", len(missing))
				for _, t := range missing {
					fmt.Printf("  %-28s %-12s %s\n", t.Name, t.Binary, t.Reason)
				}
			}
			if *listTools {
				fmt.Printf("\ntools (%d):\n", len(tools))
				for _, t := range tools {
					fmt.Printf("  %-7s %-30s %-12s %s\n", t.Kind, t.Name, t.Binary, t.Reason)
				}
			}
		}
		if rep["ok"].(bool) {
			return 0
		}
		return 1
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	switch cmd {
	case "bench":
		return benchCLI(args[1:])
	case "collab":
		return runCollabCLI(args[1:])
	case "convergence":
		return runConvergenceCLI(args[1:])
	case "combo":
		return runComboCLI(args[1:])
	case "autopilot":
		return runAutopilotCLI(args[1:])
	case "run":
		id := fs.String("id", "", "run id (default: generated)")
		scopePath := fs.String("scope", "", "scope file (required)")
		maxRequests := fs.Int("max-requests", 1000, "maximum requests")
		maxTime := fs.Duration("max-time", 0, "maximum run time (0 = unlimited)")
		maxDepth := fs.Int("max-depth", 0, "maximum cursor depth (0 = unlimited)")
		autopilot := fs.Bool("autopilot", false, "explicit autonomy opt-in (not available in M1)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *autopilot {
			return cliError("--autopilot is not available in M1; production targets stay HITL")
		}
		if strings.TrimSpace(*scopePath) == "" {
			return cliError("run requires --scope <file>")
		}
		b, err := os.ReadFile(*scopePath)
		if err != nil {
			return cliError("read scope: %v", err)
		}
		if _, err := ParseScope(bytes.NewReader(b)); err != nil {
			return cliError("invalid scope: %v", err)
		}
		runID := strings.TrimSpace(*id)
		if runID == "" {
			runID = fmt.Sprintf("run-%d", time.Now().UnixNano())
		}
		r, err := NewRun(runID, HashScopeBytes(b), Budget{
			MaxRequests: *maxRequests,
			MaxTime:     *maxTime,
			MaxDepth:    *maxDepth,
		})
		if err != nil {
			return cliError("create run: %v", err)
		}
		if _, err := NewFindingsStore(r); err != nil {
			return cliError("prepare findings: %v", err)
		}
		fmt.Printf("created run %s at phase %s\n", r.ID, r.Phase)
		if err := printRunStatus(r); err != nil {
			return cliError("status: %v", err)
		}
		return 0
	case "resume", "stop", "status":
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if len(fs.Args()) != 1 {
			return cliError("%s requires exactly one run id", cmd)
		}
		id := fs.Args()[0]
		switch cmd {
		case "resume":
			r, err := Resume(id)
			if err != nil {
				return cliError("resume %s: %v", id, err)
			}
			fmt.Printf("resumed run %s at phase %s\n", r.ID, r.Phase)
			if err := printRunStatus(r); err != nil {
				return cliError("status: %v", err)
			}
			return 0
		case "stop":
			if err := Stop(id); err != nil {
				return cliError("stop %s: %v", id, err)
			}
			r, err := LoadRun(id)
			if err != nil {
				return cliError("load %s: %v", id, err)
			}
			if err := r.DrainAndCheckpoint(); err != nil {
				return cliError("checkpoint %s: %v", id, err)
			}
			fmt.Printf("stop requested for run %s; checkpointed\n", id)
			return 0
		case "status":
			r, err := LoadRun(id)
			if err != nil {
				return cliError("load %s: %v", id, err)
			}
			if err := printRunStatus(r); err != nil {
				return cliError("status: %v", err)
			}
			return 0
		}
	}
	return cliError("unknown subcommand %q", cmd)
}

func main() {
	if len(os.Args) > 1 && isM1Command(os.Args[1]) {
		os.Exit(runCLI(os.Args[1:]))
	}

	addr := flag.String("addr", "127.0.0.1:8787", "listen address")
	dataPath := flag.String("data", "data/state.json", "state file path")
	modeFlag := flag.String("mode", "", "execution mode: manual or autopilot")
	noCrawl := flag.Bool("no-crawl", false, "constraint: disable crawl/discovery (katana/ffuf)")
	noNuclei := flag.Bool("no-nuclei", false, "constraint: disable nuclei candidates")
	noDirBrute := flag.Bool("no-dir-brute", false, "constraint: disable dir brute / ffuf discovery")
	rps := flag.Int("rps", 0, "constraint: max requests per second on the wire (overrides engagement)")
	flag.Parse()
	if *modeFlag != "" && !validEngagementMode(*modeFlag) {
		fmt.Fprintln(os.Stderr, "aegis-7: --mode must be manual or autopilot")
		os.Exit(2)
	}
	if *rps < 0 {
		fmt.Fprintln(os.Stderr, "aegis-7: --rps must be >= 0")
		os.Exit(2)
	}

	brand := loadBrand()
	if version == "dev" {
		version = brand.Version
	}
	store, err := NewStore(*dataPath, brand, defaultTools())
	if err != nil {
		fmt.Fprintf(os.Stderr, "AEGIS-7 failed to open state: %v\n", err)
		os.Exit(1)
	}
	authPath := strings.TrimSuffix(*dataPath, filepath.Ext(*dataPath)) + ".auth.json"
	vault, err := NewCredentialVault(authPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "AEGIS-7 failed to open credential vault: %v\n", err)
		os.Exit(1)
	}
	vaultForRedaction = vault
	_ = store.Update(func(st *State) error {
		scrubState(st)
		if *modeFlag != "" {
			st.Engagement.Mode = strings.ToLower(strings.TrimSpace(*modeFlag))
		}
		if *noCrawl {
			st.Engagement.Constraints.NoCrawl = true
		}
		if *noNuclei {
			st.Engagement.Constraints.NoNuclei = true
		}
		if *noDirBrute {
			st.Engagement.Constraints.NoDirBrute = true
		}
		if *rps > 0 {
			st.Engagement.Constraints.MaxRPS = *rps
			st.Engagement.MaxRPS = *rps
		}
		return nil
	})
	found := detectTools(store.data.Tools)
	store.Log("INFO", "core", fmt.Sprintf("%s %s ready; %d/%d registry tools detected on PATH", brand.Name, version, found, len(store.data.Tools)))
	if !isLoopback(*addr) {
		store.Log("WARN", "core", fmt.Sprintf("console bound to %s (non-loopback). Use a reverse proxy with authentication — the API has no built-in auth.", *addr))
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           newServer(store, staticHandler(), vault),
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Printf("  █████  AEGIS-7 %s\n  █     %s\n  █     %s\n", version, brand.Tagline, brand.Footer)
	fmt.Printf("  Console: http://%s\n  State:   %s\n", *addr, *dataPath)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
