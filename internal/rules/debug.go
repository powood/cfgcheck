package rules

import (
	"strings"

	"github.com/powood/cfgcheck/internal/analyzer"
)

type DebugRule struct{}

func (DebugRule) Name() string {
	return "debug-mode"
}

func (r DebugRule) Check(entry analyzer.Entry) *analyzer.Finding {
	key := normalizeKey(entry.Key)
	parent := parentSegment(entry.Path)

	if strings.Contains(key, "disable") || strings.HasPrefix(key, "no_") {
		return nil
	}

	isDebugKey := strings.Contains(key, "debug") ||
		(parent == "debug" && (key == "enabled" || key == "enable" || key == "active"))

	switch v := entry.Value.(type) {
	case string:
		val := strings.ToLower(strings.TrimSpace(v))
		if val == "debug" || val == "trace" {
			if isLogContext(entry.Path, key) {
				return &analyzer.Finding{
					Severity:       analyzer.SeverityLow,
					Rule:           r.Name(),
					Path:           entry.Path,
					Message:        "логирование в debug-режиме",
					Recommendation: "Поменяйте режим на более избирательный (info+).",
				}
			}
			return &analyzer.Finding{
				Severity:       analyzer.SeverityMedium,
				Rule:           r.Name(),
				Path:           entry.Path,
				Message:        "включён debug-режим приложения",
				Recommendation: "Переключите режим работы на production/release.",
			}
		}
		if isDebugKey && (val == "true" || val == "on" || val == "yes" || val == "1") {
			return &analyzer.Finding{
				Severity:       analyzer.SeverityMedium,
				Rule:           r.Name(),
				Path:           entry.Path,
				Message:        "открытый debug mode",
				Recommendation: "Отключите debug-режим (false) в production.",
			}
		}

	case bool:
		if v && isDebugKey {
			return &analyzer.Finding{
				Severity:       analyzer.SeverityMedium,
				Rule:           r.Name(),
				Path:           entry.Path,
				Message:        "открытый debug mode",
				Recommendation: "Отключите debug-режим (false) в production.",
			}
		}

	case int:
		if v == 1 && isDebugKey {
			return &analyzer.Finding{
				Severity:       analyzer.SeverityMedium,
				Rule:           r.Name(),
				Path:           entry.Path,
				Message:        "открытый debug mode",
				Recommendation: "Отключите debug-режим (false) в production.",
			}
		}

	case float64:
		if v == 1 && isDebugKey {
			return &analyzer.Finding{
				Severity:       analyzer.SeverityMedium,
				Rule:           r.Name(),
				Path:           entry.Path,
				Message:        "открытый debug mode",
				Recommendation: "Отключите debug-режим (false) в production.",
			}
		}
	}

	return nil
}

func isLogContext(path, normKey string) bool {
	if normKey == "level" || normKey == "log_level" {
		return true
	}
	for _, seg := range pathSegments(path) {
		if seg == "log" || seg == "logs" || seg == "logger" || seg == "logging" {
			return true
		}
	}
	return false
}
