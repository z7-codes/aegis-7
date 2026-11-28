package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	benchscore "aegis7/bench"
)

func gapProbe(label, payload string, status int, body string) M3Probe {
	return M3Probe{
		Label: label, Payload: payload, Status: status,
		Response: fmt.Sprintf("HTTP/1.1 %d OK\n\n%s", status, body),
	}
}

func gapProbeHeaders(label, payload string, status int, headers http.Header, body string) M3Probe {
	p := gapProbe(label, payload, status, body)
	p.Headers = headers
	return p
}

func TestGapOraclesGoldenCases(t *testing.T) {
	attacker := "https://aegis-attacker.example/phish"
	corsOrigin := "https://aegis-attacker.example"
	originHeaders := http.Header{
		"Access-Control-Allow-Origin":      []string{corsOrigin},
		"Access-Control-Allow-Credentials": []string{"true"},
	}
	redirectHeaders := http.Header{"Location": []string{attacker}}

	cases := []struct {
		name   string
		oracle string
		probes []M3Probe
		want   Verdict
	}{
		{
			name: "auth-bypass/header-opens-protected-route", oracle: "oracle-auth-bypass", want: VerdictVerified,
			probes: []M3Probe{
				gapProbe("auth-bypass-baseline", "", 401, `{"error":"request failed"}`),
				gapProbe("auth-bypass-1-X-Auth-Bypass", "seed", 200, `{"report":"LEGACY-REPORT-AUTH-BYPASS"}`),
			},
		},
		{
			name: "auth-bypass/route-was-never-protected", oracle: "oracle-auth-bypass", want: VerdictRejected,
			probes: []M3Probe{
				gapProbe("auth-bypass-baseline", "", 200, `{"report":"public"}`),
				gapProbe("auth-bypass-1-debug", "seed", 200, `{"report":"public"}`),
			},
		},
		{
			name: "auth-bypass/override-denied", oracle: "oracle-auth-bypass", want: VerdictRejected,
			probes: []M3Probe{
				gapProbe("auth-bypass-baseline", "", 401, `{"error":"request failed"}`),
				gapProbe("auth-bypass-1-debug", "seed", 401, `{"error":"request failed"}`),
			},
		},
		{
			name: "business-logic/negative-amount-accepted", oracle: "oracle-business-logic", want: VerdictVerified,
			probes: []M3Probe{
				gapProbe("business-logic-baseline", `{"quantity":1,"price":10}`, 200, `{"total":10,"marker":"CART-ACCEPTED"}`),
				gapProbe("business-logic-probe", `{"quantity":-1,"price":10}`, 200, `{"total":-10,"marker":"CART-ACCEPTED"}`),
			},
		},
		{
			name: "business-logic/unpaid-checkout-completed", oracle: "oracle-business-logic", want: VerdictVerified,
			probes: []M3Probe{
				gapProbe("business-logic-baseline", `{"step":"complete","paid":true}`, 200, `{"status":"CHECKOUT-OK"}`),
				gapProbe("business-logic-probe", `{"step":"complete","paid":false}`, 200, `{"marker":"CHECKOUT-STEP-SKIPPED"}`),
			},
		},
		{
			name: "business-logic/valid-values-only", oracle: "oracle-business-logic", want: VerdictRejected,
			probes: []M3Probe{
				gapProbe("business-logic-baseline", `{"quantity":1,"price":10}`, 200, `{"total":10}`),
				gapProbe("business-logic-probe", `{"quantity":2,"price":10}`, 200, `{"total":20}`),
			},
		},
		{
			name: "race/one-use-overlap", oracle: "oracle-race", want: VerdictVerified,
			probes: []M3Probe{
				gapProbe("race-baseline-1", "ONE-SHOT-seq", 200, `{"marker":"COUPON-REDEEMED"}`),
				gapProbe("race-baseline-2", "ONE-SHOT-seq", 409, `{"error":"request failed"}`),
				gapProbe("race-1-1", "ONE-SHOT-race-1", 200, `{"marker":"COUPON-REDEEMED"}`),
				gapProbe("race-1-2", "ONE-SHOT-race-1", 200, `{"marker":"COUPON-REDEEMED"}`),
				gapProbe("race-2-1", "ONE-SHOT-race-2", 200, `{"marker":"COUPON-REDEEMED"}`),
				gapProbe("race-2-2", "ONE-SHOT-race-2", 200, `{"marker":"COUPON-REDEEMED"}`),
			},
		},
		{
			name: "race/resource-is-not-one-use", oracle: "oracle-race", want: VerdictRejected,
			probes: []M3Probe{
				gapProbe("race-baseline-1", "code", 200, `{"marker":"ok"}`),
				gapProbe("race-baseline-2", "code", 200, `{"marker":"ok"}`),
				gapProbe("race-1-1", "code", 200, `{"marker":"ok"}`),
				gapProbe("race-1-2", "code", 200, `{"marker":"ok"}`),
			},
		},
		{
			name: "race/single-overlap-only", oracle: "oracle-race", want: VerdictSuspected,
			probes: []M3Probe{
				gapProbe("race-baseline-1", "code", 200, `{"marker":"ok"}`),
				gapProbe("race-baseline-2", "code", 409, `{"error":"request failed"}`),
				gapProbe("race-1-1", "code", 200, `{"marker":"ok"}`),
				gapProbe("race-1-2", "code", 200, `{"marker":"ok"}`),
			},
		},
		{
			name: "cors/arbitrary-origin-with-credentials", oracle: "oracle-cors-credentials", want: VerdictVerified,
			probes: []M3Probe{
				gapProbe("cors-baseline", "", 200, `{"email":"user@alpha.example"}`),
				gapProbeHeaders("cors-origin", corsOrigin, 200, originHeaders, `{"email":"user@alpha.example"}`),
				gapProbe("cors-unauthenticated", corsOrigin, 401, `{"error":"request failed"}`),
			},
		},
		{
			name: "cors/endpoint-not-protected", oracle: "oracle-cors-credentials", want: VerdictRejected,
			probes: []M3Probe{
				gapProbe("cors-baseline", "", 200, `{"email":"public"}`),
				gapProbeHeaders("cors-origin", corsOrigin, 200, originHeaders, `{"email":"public"}`),
				gapProbe("cors-unauthenticated", corsOrigin, 200, `{"email":"public"}`),
			},
		},
		{
			name: "cors/no-credentials-allowed", oracle: "oracle-cors-credentials", want: VerdictRejected,
			probes: []M3Probe{
				gapProbe("cors-baseline", "", 200, `{"email":"user@alpha.example"}`),
				gapProbeHeaders("cors-origin", corsOrigin, 200, http.Header{
					"Access-Control-Allow-Origin":      []string{corsOrigin},
					"Access-Control-Allow-Credentials": []string{"false"},
				}, `{"email":"user@alpha.example"}`),
				gapProbe("cors-unauthenticated", corsOrigin, 401, `{"error":"request failed"}`),
			},
		},
		{
			name: "graphql/foreign-email-exposed", oracle: "oracle-graphql-field-authz", want: VerdictVerified,
			probes: []M3Probe{
				gapProbe("graphql-own-profile", "", 200, `{"tenant":"alpha","email":"user@alpha.example"}`),
				gapProbe("graphql-baseline", "{ __typename }", 200, `{"data":{}}`),
				gapProbe("graphql-probe", "{ user { id email } }", 200, `{"data":{"user":{"id":"2","email":"user@beta.example"}}}`),
			},
		},
		{
			name: "graphql/own-email-only", oracle: "oracle-graphql-field-authz", want: VerdictRejected,
			probes: []M3Probe{
				gapProbe("graphql-own-profile", "", 200, `{"tenant":"alpha","email":"user@alpha.example"}`),
				gapProbe("graphql-baseline", "{ __typename }", 200, `{"data":{}}`),
				gapProbe("graphql-probe", "{ user { id email } }", 200, `{"data":{"user":{"id":"1","email":"user@alpha.example"}}}`),
			},
		},
		{
			name: "redirect/external-location", oracle: "oracle-open-redirect", want: VerdictVerified,
			probes: []M3Probe{
				gapProbeHeaders("redirect-baseline", "/aegis-safe-path", 200, nil, `{"status":"ok"}`),
				gapProbeHeaders("redirect-probe", attacker, 302, redirectHeaders, ""),
			},
		},
		{
			name: "redirect/baseline-already-external", oracle: "oracle-open-redirect", want: VerdictRejected,
			probes: []M3Probe{
				gapProbeHeaders("redirect-baseline", "/aegis-safe-path", 302, redirectHeaders, ""),
				gapProbeHeaders("redirect-probe", attacker, 302, redirectHeaders, ""),
			},
		},
		{
			name: "redirect/relative-location", oracle: "oracle-open-redirect", want: VerdictRejected,
			probes: []M3Probe{
				gapProbeHeaders("redirect-baseline", "/aegis-safe-path", 200, nil, `{"status":"ok"}`),
				gapProbeHeaders("redirect-probe", attacker, 302, http.Header{"Location": []string{"/dashboard"}}, ""),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oracle, ok := Get(tc.oracle)
			if !ok {
				t.Fatalf("oracle %s not registered", tc.oracle)
			}
			result := oracle.Verify(context.Background(), &Case{
				ID:      tc.name,
				Surface: "http://127.0.0.1:8082/probe",
				M3:      &M3Context{Probes: tc.probes},
			})
			if result.Status != tc.want {
				t.Fatalf("verdict = %s, want %s (%+v)", result.Status, tc.want, result)
			}
			if tc.want == VerdictVerified && !Reportable(result) {
				t.Fatalf("verified result is not reportable: %+v", result)
			}
			if tc.want == VerdictRejected && Reportable(result) {
				t.Fatalf("noise case became a finding: %+v", result)
			}
		})
	}
}

func TestGapClassesAreM3AndEvidenceBacked(t *testing.T) {
	classes := []struct {
		class   string
		oracle  string
		surface string
		request string
	}{
		{"auth-bypass", "oracle-auth-bypass", "GET /api/v1/legacy/report", ""},
		{"business-logic", "oracle-business-logic", "POST /api/v1/cart", `{"quantity":-1,"price":10}`},
		{"race", "oracle-race", "POST /api/v1/coupon/redeem", ""},
		{"cors-credentials", "oracle-cors-credentials", "GET /api/v1/me", ""},
		{"graphql-field-authz", "oracle-graphql-field-authz", "POST /graphql", `{"query":"{ user { id email } }"}`},
		{"open-redirect", "oracle-open-redirect", "GET /api/v1/redirect?next=", ""},
	}
	for _, tc := range classes {
		t.Run(tc.class, func(t *testing.T) {
			if !benchIsM3Class(tc.class) {
				t.Fatalf("class %s is not routed through the M3 harness", tc.class)
			}
			e := benchscore.Expectation{
				ID: "GAP-TEST", Class: tc.class, Surface: tc.surface,
				OracleID: tc.oracle, RequestBody: tc.request,
			}
			obs, ok := benchM3Observation(e)
			if !ok {
				t.Fatalf("manifest produced no evidence-backed observation")
			}
			if obs.URL == "" || obs.SeedID != "GAP-TEST" {
				t.Fatalf("incomplete observation: %+v", obs)
			}
			if _, registered := Get(tc.oracle); !registered {
				t.Fatalf("oracle %s not registered", tc.oracle)
			}
			if strings.TrimSpace(obs.ResponseBody) == "" && obs.Status != 302 {
				t.Fatalf("observation has no response evidence")
			}
		})
	}
}
