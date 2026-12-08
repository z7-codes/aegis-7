package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var chromeExtensionID = regexp.MustCompile(`^[a-p]{32}$`)

func newSessionToken() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("generate API session token: " + err.Error())
	}
	return hex.EncodeToString(raw)
}

func validSessionAuthorization(header, token string) bool {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	provided := strings.TrimSpace(header[len(prefix):])
	if len(provided) != len(token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
}

func sameOriginRequest(origin string, r *http.Request) bool {
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	requestScheme := "http"
	if r.TLS != nil {
		requestScheme = "https"
	}
	if u.Scheme != requestScheme || !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	return localRequestHost(r.Host)
}

func localRequestHost(hostport string) bool {
	host := hostport
	if parsed, _, err := net.SplitHostPort(hostport); err == nil {
		host = parsed
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func extensionTrafficOrigin(origin string, r *http.Request) bool {
	if r.URL.Path != "/api/traffic" || (r.Method != http.MethodPost && r.Method != http.MethodOptions) {
		return false
	}
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "chrome-extension" && chromeExtensionID.MatchString(u.Host) &&
		u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}
