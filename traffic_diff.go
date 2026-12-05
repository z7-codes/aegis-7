package main

// Structured differential analysis of already-captured traffic. This file
// performs no network I/O and creates no proposals: it only reads evidence
// that was collected by an approved, recorded action. It therefore does not
// need its own approval gate.

import (
	"fmt"
	"sort"
	"strings"
)

type TrafficHeaderDiff struct {
	Added   map[string]string `json:"added"`
	Removed map[string]string `json:"removed"`
	Changed map[string]string `json:"changed"`
}

type TrafficBodyDiff struct {
	Changed       bool     `json:"changed"`
	StatusChanged bool     `json:"statusChanged"`
	ShapeChanged  bool     `json:"shapeChanged"`
	ShapeA        string   `json:"shapeA,omitempty"`
	ShapeB        string   `json:"shapeB,omitempty"`
	FieldsAdded   []string `json:"fieldsAdded,omitempty"`
	FieldsRemoved []string `json:"fieldsRemoved,omitempty"`
	ContentTypeA  string   `json:"contentTypeA,omitempty"`
	ContentTypeB  string   `json:"contentTypeB,omitempty"`
	LengthA       int      `json:"lengthA"`
	LengthB       int      `json:"lengthB"`
	PreviewA      string   `json:"previewA,omitempty"`
	PreviewB      string   `json:"previewB,omitempty"`
}

type TrafficDiff struct {
	A       string            `json:"a"`
	B       string            `json:"b"`
	StatusA int               `json:"statusA"`
	StatusB int               `json:"statusB"`
	Headers TrafficHeaderDiff `json:"headers"`
	Body    TrafficBodyDiff   `json:"body"`
	Note    string            `json:"note"`
}

func diffCapturedHeaders(a, b map[string]string) TrafficHeaderDiff {
	out := TrafficHeaderDiff{
		Added:   map[string]string{},
		Removed: map[string]string{},
		Changed: map[string]string{},
	}
	keys := map[string]bool{}
	for k := range a {
		keys[strings.ToLower(k)] = true
	}
	for k := range b {
		keys[strings.ToLower(k)] = true
	}
	for k := range keys {
		va, vb := headerCI(a, k), headerCI(b, k)
		if va == vb {
			continue
		}
		switch {
		case va == "":
			out.Added[k] = vb
		case vb == "":
			out.Removed[k] = va
		default:
			out.Changed[k] = va + " => " + vb
		}
	}
	return out
}

func capturedContentType(headers map[string]string) string {
	value := headerCI(headers, "Content-Type")
	if i := strings.Index(value, ";"); i > 0 {
		value = strings.TrimSpace(value[:i])
	}
	return strings.ToLower(value)
}

func shapeFieldSet(shape string) map[string]bool {
	set := map[string]bool{}
	for _, field := range strings.Split(shape, ",") {
		if field = strings.TrimSpace(field); field != "" {
			set[field] = true
		}
	}
	return set
}

func sortedShapeDifference(a, b map[string]bool) []string {
	out := []string{}
	for field := range a {
		if !b[field] {
			out = append(out, field)
		}
	}
	sort.Strings(out)
	return out
}

// diffCapturedTraffic produces a deterministic, evidence-only comparison.
// Header names are case-insensitive, response bodies are compared both raw and
// by JSON field shape, and previews are capped like other artifact surfaces.
func diffCapturedTraffic(a, b *TrafficEntry) (TrafficDiff, error) {
	if a == nil || b == nil {
		return TrafficDiff{}, fmt.Errorf("traffic diff: both entries are required")
	}
	shapeA, shapeB := huntResponseShape(a.ResponseBody), huntResponseShape(b.ResponseBody)
	fieldsA, fieldsB := shapeFieldSet(shapeA), shapeFieldSet(shapeB)
	return TrafficDiff{
		A: a.ID, B: b.ID,
		StatusA: a.Status, StatusB: b.Status,
		Headers: diffCapturedHeaders(a.ResponseHeaders, b.ResponseHeaders),
		Body: TrafficBodyDiff{
			Changed:       a.ResponseBody != b.ResponseBody,
			StatusChanged: a.Status != b.Status,
			ShapeChanged:  shapeA != shapeB,
			ShapeA:        shapeA,
			ShapeB:        shapeB,
			FieldsAdded:   sortedShapeDifference(fieldsB, fieldsA),
			FieldsRemoved: sortedShapeDifference(fieldsA, fieldsB),
			ContentTypeA:  capturedContentType(a.ResponseHeaders),
			ContentTypeB:  capturedContentType(b.ResponseHeaders),
			LengthA:       len(a.ResponseBody),
			LengthB:       len(b.ResponseBody),
			PreviewA:      truncate(a.ResponseBody, 1200),
			PreviewB:      truncate(b.ResponseBody, 1200),
		},
		Note: "Read-only comparison of captured traffic; no request was sent by this analysis.",
	}, nil
}
