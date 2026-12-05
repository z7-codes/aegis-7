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
	case "run", "resume", "stop", "status", "bench", "collab", "convergence", "combo", "autopilot":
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

func runCLI(args []string) int {
	if len(args) == 0 {
		return cliError("missing subcommand (run|resume|stop|status|bench|collab|convergence|combo)")
	}
	cmd := args[0]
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
