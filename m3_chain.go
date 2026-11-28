package main

// Chaining oracle with exactly one rule: an SSRF or LFI hit plus an
// internal-only surface that was actually reached through it produces one
// chained finding carrying both artifacts. A single side never chains.

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var chainURLRE = regexp.MustCompile(`https?://[^\s"'<>]+`)

var chainInternalMarkers = []string{
	"SSRF-INTERNAL-METADATA-TOKEN", "LFI-CONFIRMED", "root:x:0:0:root:/root:",
	"ADMIN-CONFIG-CHECK", "audit", "admin", "internal", "secret", "token", "users",
}

type chainOracle struct{}

func (chainOracle) ID() string { return "oracle-chain" }

func (chainOracle) Verify(ctx context.Context, c *Case) OracleResult {
	if c == nil {
		return OracleResult{Status: VerdictRejected, Confidence: 0.9, Evidence: []Evidence{}}
	}
	probes := m3Probes(c)
	known := append(append([]string{}, ssrfInternalSignatures...), lfiSignatures...)
	primaryIndex := -1
	var primary Evidence
	primaryTarget := ""
	for i, p := range probes {
		label := strings.ToLower(p.Label)
		if !strings.Contains(label, "ssrf") && !strings.Contains(label, "lfi") {
			continue
		}
		body := m3Body(p.Response)
		if m3HasAny(body, known) {
			primaryIndex = i
			primaryTarget = chainHost(chainURLRE.FindString(p.Request))
			primary = m3Evidence("chain-primary-"+p.Label, p.Label, p.Request, p.Response)
			break
		}
	}
	if primaryIndex < 0 {
		return OracleResult{Status: VerdictRejected, Confidence: 0.94, Evidence: []Evidence{}}
	}
	var internal Evidence
	// The internal surface must be a distinct probe. The primary's own request
	// and response (which contain the injected internal host) never count as
	// the second half of a chain.
	for i, p := range probes {
		if i == primaryIndex {
			continue
		}
		label := strings.ToLower(p.Label)
		if !strings.Contains(label, "internal") && !strings.Contains(label, "chain") {
			continue
		}
		body := m3Body(p.Response)
		if !m3HasAny(body, chainInternalMarkers) {
			continue
		}
		target := chainURLRE.FindString(p.Request)
		host := chainHost(target)
		if target == "" || !m3InternalHost(target) || (primaryTarget != "" && host == primaryTarget) {
			continue
		}
		internal = m3Evidence("chain-internal-reach", target, p.Request, p.Response)
		break
	}
	if internal.Artifact == "" && c.SurfaceMap != nil {
		if c.SurfaceMap.Class == SurfaceClassAdmin || c.SurfaceMap.Class == SurfaceClassDebug || m3InternalHost(c.SurfaceMap.URL) {
			for i, p := range probes {
				if i == primaryIndex {
					continue
				}
				label := strings.ToLower(p.Label)
				if (!strings.Contains(label, "internal") && !strings.Contains(label, "chain")) || !m3HasAny(m3Body(p.Response), chainInternalMarkers) {
					continue
				}
				internal = m3Evidence("chain-internal-reach", c.SurfaceMap.URL, p.Request, p.Response)
				break
			}
		}
	}
	if internal.Artifact == "" {
		return OracleResult{Status: VerdictRejected, Confidence: 0.94,
			Evidence: []Evidence{primary}}
	}
	return OracleResult{
		Status: VerdictVerified, Confidence: 0.95,
		Evidence: []Evidence{primary, internal,
			m3Evidence("chain-summary", "ssrf-or-lfi+internal-only-surface", primary.Request, internal.Response)},
	}
}

func chainHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func m3InternalHost(raw string) bool {
	match := chainURLRE.FindString(raw)
	if match == "" {
		return false
	}
	u, err := url.Parse(match)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func init() { Register(chainOracle{}) }
