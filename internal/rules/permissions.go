package rules

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/powood/cfgcheck/internal/analyzer"
)

type WidePermissionsRule struct{}

func (WidePermissionsRule) Name() string {
	return "wide-permissions"
}

func (r WidePermissionsRule) Check(entry analyzer.Entry) *analyzer.Finding {
	key := normalizeKey(entry.Key)
	path := strings.ToLower(entry.Path)

	isFileModeKey := strings.Contains(key, "chmod") ||
		strings.Contains(key, "file_mode") ||
		strings.Contains(key, "dir_mode") ||
		key == "mode" ||
		strings.Contains(key, "perm")

	isPermKey := isFileModeKey ||
		strings.Contains(key, "access") ||
		strings.Contains(key, "role") ||
		strings.Contains(key, "origin") ||
		strings.Contains(path, "cors")

	switch v := entry.Value.(type) {
	case string:
		val := strings.ToLower(strings.TrimSpace(v))
		if isPermKey && (val == "*" || val == "all") {
			sev := analyzer.SeverityMedium
			if strings.Contains(key, "perm") || strings.Contains(key, "role") || strings.Contains(key, "access") {
				sev = analyzer.SeverityHigh
			}
			return &analyzer.Finding{
				Severity:       sev,
				Rule:           r.Name(),
				Path:           entry.Path,
				Message:        fmt.Sprintf("слишком широкие права доступа (%s)", v),
				Recommendation: "Укажите конкретный список разрешённых источников, ролей или прав вместо wildcard.",
			}
		}
		if isFileModeKey {
			if perm, ok := parseOctalMode(val); ok && perm&0o002 != 0 {
				return &analyzer.Finding{
					Severity:       analyzer.SeverityHigh,
					Rule:           r.Name(),
					Path:           entry.Path,
					Message:        fmt.Sprintf("слишком широкие файловые права (%s)", v),
					Recommendation: "Ограничьте права доступа до минимально необходимых (например, 0600 или 0640).",
				}
			}
		}

	case int, float64:
		if isFileModeKey && isWideNumericMode(v) {
			return &analyzer.Finding{
				Severity:       analyzer.SeverityHigh,
				Rule:           r.Name(),
				Path:           entry.Path,
				Message:        fmt.Sprintf("слишком широкие файловые права (%v)", v),
				Recommendation: "Ограничьте права доступа до минимально необходимых (например, 0600 или 0640).",
			}
		}

	case bool:
		if v && (strings.Contains(key, "allow_all") ||
			strings.Contains(key, "public_access") ||
			strings.Contains(key, "allow_anonymous") ||
			strings.Contains(key, "disable_auth") ||
			strings.Contains(key, "no_auth")) {
			return &analyzer.Finding{
				Severity:       analyzer.SeverityHigh,
				Rule:           r.Name(),
				Path:           entry.Path,
				Message:        "слишком широкий доступ (отключена авторизация или открыт публичный доступ)",
				Recommendation: "Включите аутентификацию и ограничьте доступ по принципу наименьших привилегий.",
			}
		}
	}

	return nil
}

func parseOctalMode(val string) (uint64, bool) {
	s := strings.TrimPrefix(val, "0o")
	if len(s) < 3 || len(s) > 4 {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 8, 32)
	if err != nil || n > 0o777 {
		return 0, false
	}
	return n, true
}

func isWideNumericMode(v any) bool {
	var n int
	switch num := v.(type) {
	case int:
		n = num
	case float64:
		if num != float64(int(num)) {
			return false
		}
		n = int(num)
	default:
		return false
	}
	// Восьмеричные литералы из YAML (0200..0777) уже распарсены в битовую маску (128..511).
	if n >= 0o200 && n <= 0o777 {
		return n&0o002 != 0
	}
	// Десятичные псевдо-восьмеричные права из JSON (например, 666, 776, 777).
	if n >= 600 && n <= 777 {
		perm, ok := parseOctalMode(strconv.Itoa(n))
		return ok && perm&0o002 != 0
	}
	return false
}
