package main

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCollabSubdomainIssued(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := NewCollaborator(ctx, dir, "127.0.0.1:0", "aegis-collab.lab", "test-a")
	if err != nil {
		t.Fatalf("NewCollaborator A: %v", err)
	}
	defer a.Close()
	b, err := NewCollaborator(ctx, t.TempDir(), "127.0.0.1:0", "aegis-collab.lab", "test-b")
	if err != nil {
		t.Fatalf("NewCollaborator B: %v", err)
	}
	defer b.Close()
	if a.Config.Subdomain == b.Config.Subdomain {
		t.Fatalf("subdomains collided: %s", a.Config.Subdomain)
	}
	if !strings.HasSuffix(a.Config.Subdomain, ".aegis-collab.lab") {
		t.Fatalf("unexpected subdomain %q", a.Config.Subdomain)
	}
	if !strings.Contains(a.Config.HTTPURL, "127.0.0.1:") {
		t.Fatalf("unexpected HTTP URL %q", a.Config.HTTPURL)
	}
}

func TestCollabHitCapture(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := NewCollaborator(ctx, dir, "127.0.0.1:0", "aegis-collab.lab", "hit-test")
	if err != nil {
		t.Fatalf("NewCollaborator: %v", err)
	}
	defer c.Close()
	u := c.Config.HTTPURL + "/oob/TOKEN-123?source=unit"
	resp, err := http.Get(u)
	if err != nil {
		t.Fatalf("GET collaborator: %v", err)
	}
	_ = resp.Body.Close()
	hit, ok := WaitForHit(c.Config.LogPath, c.Config.Subdomain, "TOKEN-123", time.Second)
	if !ok {
		t.Fatal("collaborator hit was not captured")
	}
	if hit.Kind != collabHitKindHTTP || hit.Path != "/oob/TOKEN-123" || hit.RunID != "hit-test" {
		t.Fatalf("unexpected hit: %+v", hit)
	}
	if hit.Query != "source=unit" {
		t.Fatalf("query not captured: %q", hit.Query)
	}
}

func TestCollabTimeout(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := NewCollaborator(ctx, dir, "127.0.0.1:0", "aegis-collab.lab", "timeout-test")
	if err != nil {
		t.Fatalf("NewCollaborator: %v", err)
	}
	defer c.Close()
	start := time.Now()
	if _, ok := WaitForHit(c.Config.LogPath, c.Config.Subdomain, "NEVER-ARRIVES", 120*time.Millisecond); ok {
		t.Fatal("unexpected hit for unknown token")
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("timeout returned too early: %s", elapsed)
	}
}

func TestCollabURLPreservesPort(t *testing.T) {
	host, port, base, err := collabURL("collab.example.test:8443")
	if err != nil {
		t.Fatalf("collabURL: %v", err)
	}
	if host != "collab.example.test" || port != 8443 {
		t.Fatalf("host=%q port=%d", host, port)
	}
	if base != "http://collab.example.test:8443" {
		t.Fatalf("base=%q", base)
	}
}

func TestCollabDNSAnswerAndConfig(t *testing.T) {
	name, qtype, qclass, question, err := parseDNSQuestion([]byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x04, 't', 'e', 's', 't', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01,
	})
	if err != nil {
		t.Fatalf("parseDNSQuestion: %v", err)
	}
	if name != "test.com" || qtype != 1 || qclass != 1 || len(question) == 0 {
		t.Fatalf("unexpected question name=%q type=%d class=%d question=%x", name, qtype, qclass, question)
	}
	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x04, 't', 'e', 's', 't', 0x00, 0x00, 0x01, 0x00, 0x01,
	}
	resp, matchedName, match := answerDNSQuery(query, "test", net.ParseIP("127.0.0.1"))
	if !match || matchedName != "test" || len(resp) < 12 {
		t.Fatalf("DNS query did not match: match=%t name=%q resp=%x", match, matchedName, resp)
	}
	conf := t.TempDir() + "/dnsmasq.conf"
	if err := WriteDNSConfig(conf, "abc.aegis-collab.lab", "127.0.0.1", "/tmp/collab.jsonl"); err != nil {
		t.Fatalf("WriteDNSConfig: %v", err)
	}
}
