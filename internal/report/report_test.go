package report_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/powood/cfgcheck/internal/analyzer"
	"github.com/powood/cfgcheck/internal/report"
)

func TestPrintTextEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := report.PrintText(&buf, "safe.json", nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(buf.String(), "проблем не найдено") {
		t.Fatalf("unexpected output: %q", buf.String())
	}
}

func TestPrintTextWithFindings(t *testing.T) {
	var buf bytes.Buffer
	findings := []analyzer.Finding{
		{
			Severity:       analyzer.SeverityHigh,
			Rule:           "weak-crypto",
			Path:           "storage.digest-algorithm",
			Message:        "слишком слабый алгоритм - MD5",
			Recommendation: "Замените на SHA-256.",
		},
	}
	if err := report.PrintText(&buf, "app.yaml", findings); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"=== app.yaml ===", "HIGH [storage.digest-algorithm]:", "MD5", "SHA-256"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q missing %q", out, want)
		}
	}
}
