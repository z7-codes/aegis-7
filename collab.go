package main

// Local out-of-band collaborator. No cloud service and no API key is used.
// The HTTP listener appends one JSON object per hit to collab.jsonl; resolver
// configuration is emitted for dnsmasq, with a small in-process DNS responder
// as a fallback when dnsmasq is not installed.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	collabDefaultDomain = "aegis-collab.lab"
	collabHitKindTarget = "target"
	collabHitKindSelf   = "selftest"
)

// CollabHit is one deterministic, machine-readable collaborator event.
type CollabHit struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Subdomain  string    `json:"subdomain"`
	RunID      string    `json:"run_id,omitempty"`
	Method     string    `json:"method,omitempty"`
	Path       string    `json:"path,omitempty"`
	Query      string    `json:"query,omitempty"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	SourceIP   string    `json:"source_ip,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	Time       time.Time `json:"time"`
}

// CollabConfig is written beside the JSONL log so an operator or OOB oracle
// can resolve the per-run subdomain without reading process output.
type CollabConfig struct {
	Subdomain   string    `json:"subdomain"`
	Domain      string    `json:"domain"`
	HTTPURL     string    `json:"http_url"`
	CallbackURL string    `json:"callback_url,omitempty"`
	HTTPPort    int       `json:"http_port,omitempty"`
	LogPath     string    `json:"log_path"`
	DNSConfig   string    `json:"dns_config,omitempty"`
	DNSListen   string    `json:"dns_listen,omitempty"`
	DNSBackend  string    `json:"dns_backend,omitempty"`
	StartedAt   time.Time `json:"started_at"`
}

// Collaborator owns the HTTP listener and the append-only hit file.
type Collaborator struct {
	Config CollabConfig

	server   *http.Server
	listener net.Listener
	mu       sync.Mutex
	file     *os.File
	closed   bool
}

// newCollabID returns a per-run random label. crypto/rand is used so two runs
// never share an OOB identifier even when started in the same millisecond.
func newCollabID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// NewCollaborator starts a loopback HTTP listener and creates <out>/collab.json
// plus <out>/collab.jsonl. The listen address may use port 0 for an ephemeral
// port, which the benchmark uses to avoid collisions between runs.
func NewCollaborator(ctx context.Context, outDir, listenAddr, domain, runID string) (*Collaborator, error) {
	if strings.TrimSpace(domain) == "" {
		domain = collabDefaultDomain
	}
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return nil, err
	}
	id, err := newCollabID()
	if err != nil {
		return nil, fmt.Errorf("collab: random id: %w", err)
	}
	subdomain := id + "." + domain
	listener, err := net.Listen("tcp", strings.TrimSpace(listenAddr))
	if err != nil {
		return nil, fmt.Errorf("collab: listen %s: %w", listenAddr, err)
	}
	logPath := filepath.Join(outDir, "collab.jsonl")
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("collab: open log: %w", err)
	}
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		_ = file.Close()
		_ = listener.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		_ = file.Close()
		_ = listener.Close()
		return nil, err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := &Collaborator{
		Config: CollabConfig{
			Subdomain: subdomain,
			Domain:    domain,
			HTTPURL:   "http://" + net.JoinHostPort(host, portText),
			HTTPPort:  port,
			LogPath:   logPath,
			StartedAt: time.Now().UTC().Truncate(time.Millisecond),
		},
		listener: listener,
		file:     file,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		explicitSelf := strings.HasPrefix(r.URL.Path, "/selftest/")
		kind, sourceIP := classifyCollabHit(r.RemoteAddr, explicitSelf)
		hit := CollabHit{
			ID:         newHitID(),
			Kind:       kind,
			Subdomain:  subdomain,
			RunID:      runID,
			Method:     r.Method,
			Path:       r.URL.Path,
			Query:      r.URL.RawQuery,
			RemoteAddr: r.RemoteAddr,
			SourceIP:   sourceIP,
			UserAgent:  r.UserAgent(),
			Time:       time.Now().UTC().Truncate(time.Millisecond),
		}
		if r.URL.Path == "/dns" && r.URL.Query().Get("name") != "" {
			hit.Path = r.URL.Query().Get("name")
			hit.Query = ""
		}
		if err := c.appendHit(hit); err != nil {
			http.Error(w, "collab log error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Aegis-Collab", "hit")
		w.WriteHeader(http.StatusNoContent)
	})
	c.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = c.server.Serve(listener)
	}()
	if err := writeBenchJSON(filepath.Join(outDir, "collab.json"), c.Config); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = ctx
	return c, nil
}

func newHitID() string {
	id, err := newCollabID()
	if err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return id
}

// classifyCollabHit is the single source of truth for OOB evidence. A hit
// counts as a target hit only when it arrived from a non-loopback, private or
// link-local address — the shape Docker assigns to lab containers. Explicit
// self-tests and host loopback traffic are always labelled selftest.
func classifyCollabHit(remoteAddr string, explicitSelf bool) (kind, sourceIP string) {
	sourceIP = strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(sourceIP); err == nil {
		sourceIP = host
	}
	sourceIP = strings.Trim(sourceIP, "[]")
	ip := net.ParseIP(sourceIP)
	kind = collabHitKindSelf
	if !explicitSelf && ip != nil && !ip.IsLoopback() && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		kind = collabHitKindTarget
	}
	return kind, sourceIP
}

func (c *Collaborator) appendHit(hit CollabHit) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("collab: closed")
	}
	b, err := json.Marshal(hit)
	if err != nil {
		return err
	}
	if _, err := c.file.Write(append(b, '\n')); err != nil {
		return err
	}
	return c.file.Sync()
}

// SelfTest produces one explicitly labelled local hit. It proves that the
// listener and JSONL tail work; it is never used as evidence that a target
// performed an OOB callback.
func (c *Collaborator) SelfTest(ctx context.Context, runID string) (CollabHit, error) {
	token, err := newCollabID()
	if err != nil {
		return CollabHit{}, err
	}
	u := c.Config.HTTPURL + "/selftest/" + token
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return CollabHit{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return CollabHit{}, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	_ = resp.Body.Close()
	hit, ok := WaitForHit(c.Config.LogPath, c.Config.Subdomain, "/selftest/"+token, collabHitKindSelf, time.Second)
	if !ok {
		return CollabHit{}, fmt.Errorf("collab: selftest hit %s not captured", token)
	}
	return hit, nil
}

// Close stops the HTTP listener and flushes the JSONL file.
func (c *Collaborator) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	err := c.file.Close()
	c.mu.Unlock()
	if c.server != nil {
		_ = c.server.Close()
	}
	if c.listener != nil {
		_ = c.listener.Close()
	}
	return err
}

// WaitForHit scans the append-only log for a hit whose subdomain and token
// both match. token may be empty to match any path. kind may be empty to match
// any classification; OOB oracles always pass collabHitKindTarget. No DNS or
// HTTP state lives in engine memory.
func WaitForHit(logPath, subdomain, token, kind string, timeout time.Duration) (CollabHit, bool) {
	if strings.TrimSpace(logPath) == "" || strings.TrimSpace(subdomain) == "" {
		return CollabHit{}, false
	}
	deadline := time.Now().Add(timeout)
	for {
		hits, err := readCollabHits(logPath)
		if err == nil {
			for i := len(hits) - 1; i >= 0; i-- {
				h := hits[i]
				if h.Subdomain != subdomain {
					continue
				}
				if kind != "" && h.Kind != kind {
					continue
				}
				if token == "" || strings.Contains(h.Path, token) || strings.Contains(h.Query, token) {
					return h, true
				}
			}
		}
		if time.Now().After(deadline) {
			return CollabHit{}, false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// WaitForTargetHit returns a hit only when its source IP was a container
// address. A selftest-only log can never satisfy this predicate.
func WaitForTargetHit(logPath, subdomain, token string, timeout time.Duration) (CollabHit, bool) {
	return WaitForHit(logPath, subdomain, token, collabHitKindTarget, timeout)
}

func readCollabHits(path string) ([]CollabHit, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := []CollabHit{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var hit CollabHit
		if json.Unmarshal([]byte(line), &hit) == nil {
			out = append(out, hit)
		}
	}
	return out, scanner.Err()
}

// WriteDNSConfig emits a dnsmasq-compatible wildcard rule for the run's
// subdomain. The file is static evidence; no cloud resolver is contacted.
func WriteDNSConfig(path, subdomain, answerIP, listenAddr, logPath string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = "127.0.0.1"
	}
	body := fmt.Sprintf(`# Generated by aegis collab. Local lab use only.
domain-needed
bogus-priv
no-resolv
listen-address=%s
port=5353
address=/%s/%s
log-queries
log-facility=%s
`, listenAddr, subdomain, answerIP, logPath)
	return os.WriteFile(path, []byte(body), 0644)
}

// collabDNS is a minimal resolver fallback so the collaborator still works on
// hosts where dnsmasq is unavailable. It logs matching queries to collab.jsonl.
type collabDNS struct {
	conn      *net.UDPConn
	subdomain string
	answer    net.IP
	logPath   string
	mu        sync.Mutex
	closed    bool
}

func startCollabDNS(ctx context.Context, addr, subdomain, answerIP, logPath string) (*collabDNS, error) {
	ip := net.ParseIP(strings.TrimSpace(answerIP))
	if ip == nil || (ip.To4() == nil && ip.To16() == nil) {
		return nil, fmt.Errorf("invalid DNS answer %q", answerIP)
	}
	ua, err := net.ResolveUDPAddr("udp", strings.TrimSpace(addr))
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	d := &collabDNS{conn: conn, subdomain: strings.TrimSuffix(subdomain, "."), answer: ip, logPath: logPath}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resp, name, ok := answerDNSQuery(buf[:n], d.subdomain, d.answer)
			if resp != nil {
				_, _ = conn.WriteToUDP(resp, remote)
			}
			if ok {
				d.record(ctx, name, remote.String())
			}
		}
	}()
	return d, nil
}

func answerDNSQuery(query []byte, subdomain string, answer net.IP) ([]byte, string, bool) {
	if len(query) < 12 {
		return nil, "", false
	}
	name, qtype, qclass, question, err := parseDNSQuestion(query)
	if err != nil {
		return nil, "", false
	}
	match := strings.EqualFold(name, subdomain) || strings.HasSuffix(strings.ToLower(name), "."+strings.ToLower(subdomain))
	header := append([]byte(nil), query[:12]...)
	flags := binary.BigEndian.Uint16(header[2:4])
	flags |= 0x8400 // QR + RA
	if !match {
		flags |= 0x0003 // NXDOMAIN
		binary.BigEndian.PutUint16(header[2:4], flags)
		binary.BigEndian.PutUint16(header[6:8], 0)
		return append(header, question...), name, false
	}
	binary.BigEndian.PutUint16(header[2:4], flags)
	binary.BigEndian.PutUint16(header[6:8], 1)
	resp := append(header, question...)
	rr := []byte{0xc0, 0x0c}
	rr = binary.BigEndian.AppendUint16(rr, qtype)
	rr = binary.BigEndian.AppendUint16(rr, qclass)
	rr = binary.BigEndian.AppendUint32(rr, 60)
	raw := answer
	if answer.To4() != nil {
		raw = answer.To4()
		rr = binary.BigEndian.AppendUint16(rr, 4)
	} else {
		rr = binary.BigEndian.AppendUint16(rr, 16)
	}
	rr = append(rr, []byte(raw)...)
	return append(resp, rr...), name, true
}

func parseDNSQuestion(query []byte) (string, uint16, uint16, []byte, error) {
	qd := int(binary.BigEndian.Uint16(query[4:6]))
	if qd < 1 {
		return "", 0, 0, nil, errors.New("dns: no question")
	}
	i := 12
	labels := []string{}
	for i < len(query) {
		n := int(query[i])
		if n == 0 {
			i++
			break
		}
		if n&0xc0 != 0 || i+1+n > len(query) {
			return "", 0, 0, nil, errors.New("dns: unsupported name")
		}
		labels = append(labels, string(query[i+1:i+1+n]))
		i += 1 + n
	}
	if i+4 > len(query) {
		return "", 0, 0, nil, errors.New("dns: truncated question")
	}
	qtype := binary.BigEndian.Uint16(query[i : i+2])
	qclass := binary.BigEndian.Uint16(query[i+2 : i+4])
	question := append([]byte(nil), query[12:i+4]...)
	return strings.Join(labels, "."), qtype, qclass, question, nil
}

func (d *collabDNS) record(ctx context.Context, name, remote string) {
	if ctx.Err() != nil {
		return
	}
	kind, sourceIP := classifyCollabHit(remote, false)
	hit := CollabHit{
		ID:         newHitID(),
		Kind:       kind,
		Subdomain:  d.subdomain,
		Path:       name,
		RemoteAddr: remote,
		SourceIP:   sourceIP,
		Time:       time.Now().UTC().Truncate(time.Millisecond),
	}
	b, err := json.Marshal(hit)
	if err != nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	f, err := os.OpenFile(d.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

func (d *collabDNS) Close() error {
	if d == nil || d.conn == nil {
		return nil
	}
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	return d.conn.Close()
}

func runCollabCLI(args []string) int {
	fs := flag.NewFlagSet("collab", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	out := fs.String("out", "collab", "directory for collab.json and collab.jsonl")
	listen := fs.String("listen", "127.0.0.1:8083", "HTTP listen address")
	domain := fs.String("domain", collabDefaultDomain, "DNS suffix for the per-run subdomain")
	dnsListen := fs.String("dns-listen", "", "DNS listen address (for example 127.0.0.1:5353)")
	dnsMode := fs.String("dns-mode", "auto", "DNS backend: auto, dnsmasq, go, or off")
	dnsAnswer := fs.String("dns-answer", "127.0.0.1", "A record returned for the generated subdomain")
	wait := fs.Duration("wait", 0, "exit after this duration (0 = until interrupt)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) != 0 {
		return cliError("collab takes no positional arguments")
	}
	mode := strings.ToLower(strings.TrimSpace(*dnsMode))
	switch mode {
	case "auto", "dnsmasq", "go", "off":
	default:
		return cliError("invalid --dns-mode %q", *dnsMode)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *wait > 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, *wait)
		defer stop()
	}
	c, err := NewCollaborator(ctx, *out, *listen, *domain, "cli")
	if err != nil {
		return cliError("start collaborator: %v", err)
	}
	defer c.Close()
	fmt.Printf("subdomain: %s\n", c.Config.Subdomain)
	fmt.Printf("http: %s\n", c.Config.HTTPURL)
	fmt.Printf("log: %s\n", c.Config.LogPath)

	var dns backendCloser
	if strings.TrimSpace(*dnsListen) != "" && mode != "off" {
		host, port, err := net.SplitHostPort(*dnsListen)
		if err != nil {
			return cliError("invalid --dns-listen: %v", err)
		}
		confPath := filepath.Join(*out, "dnsmasq.conf")
		if err := WriteDNSConfig(confPath, c.Config.Subdomain, *dnsAnswer, host, c.Config.LogPath); err != nil {
			return cliError("write dnsmasq config: %v", err)
		}
		c.Config.DNSConfig = confPath
		c.Config.DNSListen = *dnsListen
		useDNSMasq := false
		if mode == "dnsmasq" {
			useDNSMasq = true
		} else if mode == "auto" {
			_, err := exec.LookPath("dnsmasq")
			useDNSMasq = err == nil
		}
		if useDNSMasq {
			path, err := exec.LookPath("dnsmasq")
			if err != nil {
				return cliError("dnsmasq requested but not installed: %v", err)
			}
			args := []string{"-d", "-C", confPath, "--listen-address=" + host, "--port=" + port}
			cmd := exec.CommandContext(ctx, path, args...)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				return cliError("start dnsmasq: %v", err)
			}
			dns = &cmdCloser{cmd: cmd}
			c.Config.DNSBackend = "dnsmasq"
			fmt.Printf("dnsmasq config: %s\n", confPath)
			go func() { _ = cmd.Wait() }()
		} else {
			fallback, err := startCollabDNS(ctx, *dnsListen, c.Config.Subdomain, *dnsAnswer, c.Config.LogPath)
			if err != nil {
				return cliError("start DNS fallback: %v", err)
			}
			dns = fallback
			c.Config.DNSBackend = "go-fallback"
			fmt.Printf("dnsmasq config: %s (dnsmasq not found; using in-process resolver)\n", confPath)
		}
		defer dns.Close()
	}
	if err := writeBenchJSON(filepath.Join(*out, "collab.json"), c.Config); err != nil {
		return cliError("write collab config: %v", err)
	}
	fmt.Println("tail: waiting for hits (ctrl-c to stop)")

	offset := int64(0)
	if st, err := os.Stat(c.Config.LogPath); err == nil {
		offset = st.Size()
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(200 * time.Millisecond):
		}
		next, lines := readNewLines(c.Config.LogPath, offset)
		if next >= offset {
			offset = next
		}
		for _, line := range lines {
			fmt.Println(line)
		}
	}
	return 0
}

type backendCloser interface{ Close() error }

type cmdCloser struct{ cmd *exec.Cmd }

func (c *cmdCloser) Close() error {
	if c.cmd.Process == nil {
		return nil
	}
	return c.cmd.Process.Kill()
}

func readNewLines(path string, offset int64) (int64, []string) {
	f, err := os.Open(path)
	if err != nil {
		return offset, nil
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return offset, nil
	}
	scanner := bufio.NewScanner(f)
	out := []string{}
	for scanner.Scan() {
		out = append(out, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return offset, nil
	}
	st, err := f.Stat()
	if err != nil {
		return offset, out
	}
	return st.Size(), out
}

// collabURL parses --collab <host>. A bare host defaults to port 80; an
// explicit port is preserved for scope matching.
func collabURL(raw string) (host string, port int, base string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, "", errors.New("empty collaborator host")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", 0, "", fmt.Errorf("invalid collaborator host %q", raw)
	}
	port = 80
	if u.Scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return "", 0, "", err
		}
		port = n
	}
	host = u.Hostname()
	base = strings.TrimSuffix(u.String(), "/")
	return host, port, base, nil
}
