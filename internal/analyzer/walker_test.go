package analyzer_test

import (
	"testing"

	"github.com/powood/cfgcheck/internal/analyzer"
	"github.com/powood/cfgcheck/internal/parser"
)

func TestWalkNestedDeterministicAndArrays(t *testing.T) {
	rawYAML := []byte(`
version: "2.2"
log:
  level: debug
server:
  host: "0.0.0.0"
  allowed_ips:
    - "10.0.0.1"
    - "10.0.0.2"
  endpoints:
    - path: "/api"
      tls: false
`)

	reg := parser.NewRegistry()
	tree, err := reg.Parse(rawYAML, "app.yaml")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}

	entries := analyzer.Walk(tree)

	wantPaths := []string{
		"log.level",
		"server.allowed_ips[0]",
		"server.allowed_ips[1]",
		"server.endpoints[0].path",
		"server.endpoints[0].tls",
		"server.host",
		"version",
	}

	if len(entries) != len(wantPaths) {
		t.Fatalf("got %d entries, want %d: %#v", len(entries), len(wantPaths), entries)
	}

	for i, want := range wantPaths {
		if entries[i].Path != want {
			t.Errorf("entries[%d].Path = %q, want %q", i, entries[i].Path, want)
		}
	}

	if entries[1].Key != "allowed_ips" || entries[1].Value != "10.0.0.1" {
		t.Errorf("unexpected array element entry: %#v", entries[1])
	}
	hostEntry := entries[5]
	if hostEntry.Siblings == nil || hostEntry.Siblings["allowed_ips"] == nil {
		t.Errorf("expected Siblings to include allowed_ips, got %#v", hostEntry.Siblings)
	}
}

func TestWalkMapAnyAny(t *testing.T) {
	root := map[any]any{
		8080: true,
		"a":  "ok",
	}
	entries := analyzer.Walk(root)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].Path != "8080" || entries[1].Path != "a" {
		t.Fatalf("unexpected paths: %#v", entries)
	}
}

func TestAnalyzerEmptyFindingsIsNonNilSlice(t *testing.T) {
	eng := analyzer.New()
	findings := eng.Analyze(map[string]any{"version": "1.0"})
	if findings == nil {
		t.Fatal("expected non-nil empty slice for JSON [] compatibility, got nil")
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
}
