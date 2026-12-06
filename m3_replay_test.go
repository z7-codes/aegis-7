package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

func testScopeForServer(t *testing.T, srv *httptest.Server) *Scope {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &Scope{AllowHosts: []string{u.Host}}
}

func TestSQLIReplayOracleReachesMinimumTwoRequests(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	o, ok := Get("oracle-sqli")
	if !ok {
		t.Fatal("oracle-sqli not registered")
	}
	_ = o.Verify(context.Background(), &Case{
		Surface:    srv.URL + "/search?q=test",
		SurfaceMap: &Surface{URL: srv.URL + "/search?q=test", Method: "GET", Params: []Param{{Name: "q", Value: "test", In: "query"}}},
		Client:     srv.Client(),
		Scope:      testScopeForServer(t, srv),
		M3:         &M3Context{Probes: []M3Probe{{Label: "seed", Response: "HTTP/1.1 200 OK\r\n\r\nok"}}},
	})
	if got := atomic.LoadInt32(&hits); got < 2 {
		t.Fatalf("expected >=2 requests to reach oracle, got %d", got)
	}
}

func TestSSTIReplayOracleReachesMinimumTwoRequests(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	o, ok := Get("oracle-ssti")
	if !ok {
		t.Fatal("oracle-ssti not registered")
	}
	_ = o.Verify(context.Background(), &Case{
		Surface:    srv.URL + "/render?template=hello",
		SurfaceMap: &Surface{URL: srv.URL + "/render?template=hello", Method: "GET", Params: []Param{{Name: "template", Value: "hello", In: "query"}}},
		Client:     srv.Client(),
		Scope:      testScopeForServer(t, srv),
		M3:         &M3Context{Probes: []M3Probe{{Label: "seed", Response: "HTTP/1.1 200 OK\r\n\r\nok"}}},
	})
	if got := atomic.LoadInt32(&hits); got < 2 {
		t.Fatalf("expected >=2 requests to reach oracle, got %d", got)
	}
}

func TestLFIReplayOracleReachesMinimumTwoRequests(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	o, ok := Get("oracle-lfi")
	if !ok {
		t.Fatal("oracle-lfi not registered")
	}
	_ = o.Verify(context.Background(), &Case{
		Surface:    srv.URL + "/download?file=readme.txt",
		SurfaceMap: &Surface{URL: srv.URL + "/download?file=readme.txt", Method: "GET", Params: []Param{{Name: "file", Value: "readme.txt", In: "query"}}},
		Client:     srv.Client(),
		Scope:      testScopeForServer(t, srv),
		M3:         &M3Context{Probes: []M3Probe{{Label: "seed", Response: "HTTP/1.1 200 OK\r\n\r\nok"}}},
	})
	if got := atomic.LoadInt32(&hits); got < 2 {
		t.Fatalf("expected >=2 requests to reach oracle, got %d", got)
	}
}

func TestSSRFReplayOracleReachesMinimumTwoRequests(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	o, ok := Get("oracle-ssrf")
	if !ok {
		t.Fatal("oracle-ssrf not registered")
	}
	_ = o.Verify(context.Background(), &Case{
		Surface:    srv.URL + "/fetch?url=http://example.com",
		SurfaceMap: &Surface{URL: srv.URL + "/fetch?url=http://example.com", Method: "GET", Params: []Param{{Name: "url", Value: "http://example.com", In: "query"}}},
		Client:     srv.Client(),
		Scope:      testScopeForServer(t, srv),
		M3:         &M3Context{Probes: []M3Probe{{Label: "seed", Response: "HTTP/1.1 200 OK\r\n\r\nok"}}},
	})
	if got := atomic.LoadInt32(&hits); got < 2 {
		t.Fatalf("expected >=2 requests to reach oracle, got %d", got)
	}
}
