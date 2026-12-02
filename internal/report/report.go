package report

import (
	"fmt"
	"io"

	"github.com/powood/cfgcheck/internal/analyzer"
)

func PrintText(w io.Writer, source string, findings []analyzer.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintf(w, "%s: проблем не найдено.\n", source)
		return err
	}

	if source != "" {
		if _, err := fmt.Fprintf(w, "=== %s ===\n", source); err != nil {
			return err
		}
	}

	for _, f := range findings {
		if f.Path != "" {
			if _, err := fmt.Fprintf(w, "%s [%s]: %s. %s\n", f.Severity, f.Path, f.Message, f.Recommendation); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(w, "%s: %s. %s\n", f.Severity, f.Message, f.Recommendation); err != nil {
			return err
		}
	}
	return nil
}
