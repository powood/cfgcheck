package rules

import (
	"strconv"
	"strings"

	"github.com/powood/cfgcheck/internal/analyzer"
)

var restrictionKeys = []string{
	"allowed_ips", "allow_list", "allowlist", "whitelist",
	"trusted_proxies", "firewall", "cidr", "allowed_hosts",
}

type WildcardBindRule struct{}

func (WildcardBindRule) Name() string {
	return "wildcard-bind"
}

func (r WildcardBindRule) Check(entry analyzer.Entry) *analyzer.Finding {
	raw, ok := entry.Value.(string)
	if !ok {
		return nil
	}
	val := strings.ToLower(strings.TrimSpace(raw))

	isWildcard := val == "0.0.0.0" ||
		strings.HasPrefix(val, "0.0.0.0:") ||
		strings.Contains(val, "://0.0.0.0") ||
		val == "::" ||
		val == "[::]" ||
		strings.HasPrefix(val, "[::]:") ||
		strings.HasPrefix(val, "*:") ||
		isImplicitBindPort(val)

	if !isWildcard || hasRestriction(entry.Siblings) {
		return nil
	}

	return &analyzer.Finding{
		Severity:       analyzer.SeverityMedium,
		Rule:           r.Name(),
		Path:           entry.Path,
		Message:        "использование 0.0.0.0 (или прослушивание всех интерфейсов) без ограничений доступа",
		Recommendation: "Привяжите сервис к 127.0.0.1 или настройте явные ограничения (allowed_ips / firewall).",
	}
}

func isImplicitBindPort(val string) bool {
	if !strings.HasPrefix(val, ":") || len(val) < 2 {
		return false
	}
	port, err := strconv.Atoi(val[1:])
	return err == nil && port >= 1 && port <= 65535
}

func hasRestriction(siblings map[string]any) bool {
	for k, v := range siblings {
		normKey := normalizeKey(k)
		matched := false
		for _, rk := range restrictionKeys {
			if strings.Contains(normKey, rk) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if isEffectiveRestrictionValue(v) {
			return true
		}
	}
	return false
}

func isEffectiveRestrictionValue(v any) bool {
	switch val := v.(type) {
	case nil:
		return false
	case bool:
		return val
	case string:
		s := strings.ToLower(strings.TrimSpace(val))
		if s == "" || s == "false" || s == "disabled" || s == "disable" || s == "none" || s == "off" ||
			s == "*" || s == "0.0.0.0/0" || s == "::/0" {
			return false
		}
		return true
	case []any:
		if len(val) == 0 {
			return false
		}
		for _, item := range val {
			if s, ok := item.(string); ok {
				trimmed := strings.TrimSpace(s)
				if trimmed == "*" || trimmed == "0.0.0.0/0" || trimmed == "::/0" {
					return false
				}
			}
		}
		return true
	default:
		return true
	}
}
