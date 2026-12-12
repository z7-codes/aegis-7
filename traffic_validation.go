package main

// Deterministic validation of already-captured traffic. This mirrors the
// coordinator/validator separation used by autonomous pentest platforms: the
// advisor proposes, a human approves, and these rules decide what the recorded
// evidence actually supports. This file sends no requests, creates no approvals
// and never changes a finding's validatedBy or originality fields.

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const (
	trafficVerdictCandidate   = "candidate"
	trafficVerdictNeedsReview = "needs-review"
)

type TrafficVerdict struct {
	Rule           string   `json:"rule"`
	Class          string   `json:"class"`
	Status         string   `json:"status"`
	Confidence     int      `json:"confidence"`
	Summary        string   `json:"summary"`
	Evidence       []string `json:"evidence"`
	NotConfirmed   []string `json:"notConfirmed"`
	TrafficIDs     []string `json:"trafficIds"`
	TaskID         string   `json:"taskId,omitempty"`
	SuggestedCheck string   `json:"suggestedCheck"`
}

type TrafficValidationReport struct {
	Reviewed int              `json:"reviewed"`
	Verdicts []TrafficVerdict `json:"verdicts"`
	Note     string           `json:"note"`
}

type trafficRule func([]*TrafficEntry) []TrafficVerdict

var (
	xssMarkerRe        = regexp.MustCompile(`(?i)(<script|<svg|<img|onerror=|onload=|javascript:)`)
	directoryListingRe = regexp.MustCompile(`(?i)<title>\s*index of /`)
	sqlErrorMarkers    = []*regexp.Regexp{
		regexp.MustCompile(`(?i)you have an error in your sql syntax`),
		regexp.MustCompile(`(?i)warning: mysql_`),
		regexp.MustCompile(`(?i)postgresql.*error`),
		regexp.MustCompile(`(?i)error\s+syntax error at or near`),
		regexp.MustCompile(`(?i)unclosed quotation mark after the character string`),
		regexp.MustCompile(`(?i)microsoft ole db provider for sql server`),
		regexp.MustCompile(`(?i)\bora-\d{5}\b`),
		regexp.MustCompile(`(?i)sqlite/jdbcdriver`),
	}
)

// validateCapturedTraffic applies independent, narrow rules to recorded
// requests and responses. A rule may produce a candidate lead, but it never
// promotes that lead into a validated finding.
func validateCapturedTraffic(entries []*TrafficEntry) TrafficValidationReport {
	report := TrafficValidationReport{
		Reviewed: len(entries),
		Verdicts: []TrafficVerdict{},
		Note:     "Read-only validation of captured evidence; no request was sent, no approval was created, and findings remain pending human validation.",
	}
	rules := []trafficRule{
		trafficCORSRule,
		trafficOpenRedirectRule,
		trafficReflectedXSSRule,
		trafficSQLErrorRule,
		trafficDirectoryListingRule,
	}
	for _, rule := range rules {
		report.Verdicts = append(report.Verdicts, rule(entries)...)
	}
	sort.SliceStable(report.Verdicts, func(i, j int) bool {
		if report.Verdicts[i].Confidence != report.Verdicts[j].Confidence {
			return report.Verdicts[i].Confidence > report.Verdicts[j].Confidence
		}
		if report.Verdicts[i].Rule != report.Verdicts[j].Rule {
			return report.Verdicts[i].Rule < report.Verdicts[j].Rule
		}
		return strings.Join(report.Verdicts[i].TrafficIDs, ",") < strings.Join(report.Verdicts[j].TrafficIDs, ",")
	})
	for i := range report.Verdicts {
		report.Verdicts[i].Summary = redactSecrets(report.Verdicts[i].Summary)
		report.Verdicts[i].SuggestedCheck = redactSecrets(report.Verdicts[i].SuggestedCheck)
		for j, evidence := range report.Verdicts[i].Evidence {
			report.Verdicts[i].Evidence[j] = redactSecrets(truncate(evidence, 400))
		}
	}
	return report
}

func trafficCORSRule(entries []*TrafficEntry) []TrafficVerdict {
	out := []TrafficVerdict{}
	for _, e := range entries {
		if e == nil || e.Status < 200 || e.Status >= 400 {
			continue
		}
		origin := strings.TrimSpace(headerCI(e.RequestHeaders, "Origin"))
		allowOrigin := strings.TrimSpace(headerCI(e.ResponseHeaders, "Access-Control-Allow-Origin"))
		allowCreds := strings.TrimSpace(headerCI(e.ResponseHeaders, "Access-Control-Allow-Credentials"))
		if origin == "" || !strings.EqualFold(allowOrigin, origin) || !strings.EqualFold(allowCreds, "true") {
			continue
		}
		requestHost := hostFromValue(e.URL)
		originHost := hostFromValue(origin)
		if requestHost == "" || originHost == "" || strings.EqualFold(requestHost, originHost) {
			continue
		}
		out = append(out, TrafficVerdict{
			Rule:       "cors-credentialed-origin-reflection",
			Class:      "CORS misconfiguration",
			Status:     trafficVerdictCandidate,
			Confidence: 88,
			Summary:    "A cross-origin request was reflected with credentialed CORS consent.",
			Evidence: []string{
				fmt.Sprintf("Origin: %s", origin),
				fmt.Sprintf("Access-Control-Allow-Origin: %s", allowOrigin),
				fmt.Sprintf("Access-Control-Allow-Credentials: %s", allowCreds),
				fmt.Sprintf("Target host: %s; response status: %d", requestHost, e.Status),
			},
			NotConfirmed: []string{
				"This response alone does not establish that a victim's browser can read sensitive data using credentials.",
				"The captured traffic does not establish whether the origin is intentionally allow-listed.",
			},
			TrafficIDs:     []string{e.ID},
			TaskID:         e.TaskID,
			SuggestedCheck: "Confirm the origin is not on an explicit allow-list, then propose an approved credentialed cross-origin read.",
		})
	}
	return out
}

func trafficOpenRedirectRule(entries []*TrafficEntry) []TrafficVerdict {
	out := []TrafficVerdict{}
	for _, e := range entries {
		if e == nil || e.Status < 300 || e.Status >= 400 {
			continue
		}
		location := strings.TrimSpace(headerCI(e.ResponseHeaders, "Location"))
		if location == "" {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(e.URL))
		if err != nil {
			continue
		}
		for key, values := range u.Query() {
			matched := false
			for _, raw := range values {
				target, err := url.Parse(raw)
				if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
					continue
				}
				if strings.EqualFold(target.Hostname(), u.Hostname()) {
					continue
				}
				absolute := target.Scheme + "://" + target.Host
				if location != raw && !strings.HasPrefix(location, absolute) && !strings.HasPrefix(location, "//"+target.Host) {
					continue
				}
				out = append(out, TrafficVerdict{
					Rule:       "open-redirect-location-echo",
					Class:      "Open redirect",
					Status:     trafficVerdictCandidate,
					Confidence: 86,
					Summary:    "A query parameter carrying an external URL was echoed into the response Location header.",
					Evidence: []string{
						fmt.Sprintf("Parameter %q: %s", key, raw),
						fmt.Sprintf("Location: %s", location),
						fmt.Sprintf("Response status: %d", e.Status),
					},
					NotConfirmed: []string{
						"The response does not establish security impact beyond redirecting to an external URL.",
						"The captured traffic does not establish whether this external handoff is intentional.",
					},
					TrafficIDs:     []string{e.ID},
					TaskID:         e.TaskID,
					SuggestedCheck: "Confirm the destination is attacker-controlled and that the redirect is not an intended external handoff.",
				})
				matched = true
				break
			}
			if matched {
				break
			}
		}
	}
	return out
}

func trafficReflectedXSSRule(entries []*TrafficEntry) []TrafficVerdict {
	out := []TrafficVerdict{}
	for _, e := range entries {
		if e == nil || strings.TrimSpace(e.ResponseBody) == "" {
			continue
		}
		contentType := capturedContentType(e.ResponseHeaders)
		if !strings.Contains(contentType, "html") && !strings.Contains(contentType, "xml") {
			continue
		}
		inputs := []string{}
		if u, err := url.Parse(strings.TrimSpace(e.URL)); err == nil {
			for _, values := range u.Query() {
				inputs = append(inputs, values...)
			}
		}
		if strings.Contains(capturedContentType(e.RequestHeaders), "x-www-form-urlencoded") {
			if form, err := url.ParseQuery(e.RequestBody); err == nil {
				for _, values := range form {
					inputs = append(inputs, values...)
				}
			}
		}
		for _, value := range inputs {
			if len(value) < 8 || !xssMarkerRe.MatchString(value) || !strings.Contains(e.ResponseBody, value) {
				continue
			}
			out = append(out, TrafficVerdict{
				Rule:       "reflected-script-marker",
				Class:      "Reflected XSS",
				Status:     trafficVerdictCandidate,
				Confidence: 82,
				Summary:    "A script-like input value appeared verbatim in an HTML or XML response.",
				Evidence: []string{
					fmt.Sprintf("Reflected input: %s", value),
					fmt.Sprintf("Response Content-Type: %s", contentType),
					fmt.Sprintf("Response status: %d", e.Status),
				},
				NotConfirmed: []string{
					"Reflection alone does not establish script execution; the parsing context, browser behavior, and applicable protections remain untested.",
				},
				TrafficIDs:     []string{e.ID},
				TaskID:         e.TaskID,
				SuggestedCheck: "Propose an approved browser-rendered proof to confirm script execution before filing.",
			})
			break
		}
	}
	return out
}

func trafficSQLErrorRule(entries []*TrafficEntry) []TrafficVerdict {
	out := []TrafficVerdict{}
	for _, e := range entries {
		if e == nil || strings.TrimSpace(e.ResponseBody) == "" {
			continue
		}
		matches := []string{}
		seen := map[string]bool{}
		for _, marker := range sqlErrorMarkers {
			found := marker.FindString(e.ResponseBody)
			if found == "" || seen[strings.ToLower(found)] {
				continue
			}
			seen[strings.ToLower(found)] = true
			matches = append(matches, found)
		}
		if len(matches) == 0 || (e.Status < 500 && len(matches) < 2) {
			continue
		}
		status := trafficVerdictCandidate
		confidence := 72
		if e.Status < 500 {
			status = trafficVerdictNeedsReview
			confidence = 60
		}
		out = append(out, TrafficVerdict{
			Rule:       "database-error-disclosure",
			Class:      "SQL error disclosure",
			Status:     status,
			Confidence: confidence,
			Summary:    "Database engine error text was disclosed in the captured response.",
			Evidence: []string{
				"Error markers: " + strings.Join(matches, " | "),
				fmt.Sprintf("Response status: %d", e.Status),
				fmt.Sprintf("Response preview: %s", truncate(e.ResponseBody, 300)),
			},
			NotConfirmed: []string{
				"Database error text does not establish that attacker-controlled input reaches a query unsafely or enables data access or modification.",
			},
			TrafficIDs:     []string{e.ID},
			TaskID:         e.TaskID,
			SuggestedCheck: "Map the input that produced this response and confirm the error is reachable through an approved request.",
		})
	}
	return out
}

func trafficDirectoryListingRule(entries []*TrafficEntry) []TrafficVerdict {
	out := []TrafficVerdict{}
	for _, e := range entries {
		if e == nil || e.Status != 200 || !directoryListingRe.MatchString(e.ResponseBody) {
			continue
		}
		out = append(out, TrafficVerdict{
			Rule:       "directory-listing-title",
			Class:      "Directory listing",
			Status:     trafficVerdictNeedsReview,
			Confidence: 64,
			Summary:    "The response body contains a directory-index title.",
			Evidence: []string{
				fmt.Sprintf("URL: %s", e.URL),
				fmt.Sprintf("Response status: %d", e.Status),
				fmt.Sprintf("Response preview: %s", truncate(e.ResponseBody, 300)),
			},
			NotConfirmed: []string{
				"A directory index does not establish that its contents are sensitive or unintentionally public.",
			},
			TrafficIDs:     []string{e.ID},
			TaskID:         e.TaskID,
			SuggestedCheck: "Confirm the listing exposes files that are not intentionally public before filing.",
		})
	}
	return out
}
