package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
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

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "listen address")
	dataPath := flag.String("data", "data/state.json", "state file path")
	flag.Parse()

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
