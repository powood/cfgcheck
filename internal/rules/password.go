package rules

import (
	"net/url"
	"strings"

	"github.com/powood/cfgcheck/internal/analyzer"
)

var secretFinalTokens = map[string]bool{
	"password":    true,
	"passwd":      true,
	"pwd":         true,
	"passphrase":  true,
	"secret":      true,
	"token":       true,
	"credentials": true,
}

var secretKeyPrefixes = map[string]bool{
	"api":        true,
	"private":    true,
	"secret":     true,
	"access":     true,
	"signing":    true,
	"auth":       true,
	"jwt":        true,
	"master":     true,
	"encryption": true,
}

type PlaintextPasswordRule struct{}

func (PlaintextPasswordRule) Name() string {
	return "plaintext-password"
}

func (r PlaintextPasswordRule) Check(entry analyzer.Entry) *analyzer.Finding {
	raw, ok := entry.Value.(string)
	if !ok {
		return nil
	}
	val := strings.TrimSpace(raw)
	if val == "" || isSafePlaceholder(val) {
		return nil
	}

	if strings.Contains(val, "://") {
		if u, err := url.Parse(val); err == nil && u.User != nil {
			if pass, hasPass := u.User.Password(); hasPass && !isSafePlaceholder(pass) {
				return &analyzer.Finding{
					Severity:       analyzer.SeverityHigh,
					Rule:           r.Name(),
					Path:           entry.Path,
					Message:        "пароль в открытом виде внутри строки подключения (URL/DSN)",
					Recommendation: "Передавайте пароль через переменные окружения или менеджер секретов.",
				}
			}
		}
	}

	if isSensitiveKey(entry.Key) {
		return &analyzer.Finding{
			Severity:       analyzer.SeverityHigh,
			Rule:           r.Name(),
			Path:           entry.Path,
			Message:        "пароль или секрет в открытом виде",
			Recommendation: "Вынесите секрет в переменные окружения или менеджер секретов (Vault/KMS).",
		}
	}

	return nil
}

func isSensitiveKey(key string) bool {
	norm := normalizeKey(key)
	if norm == "" {
		return false
	}
	if norm == "apikey" {
		return true
	}

	tokens := strings.Split(norm, "_")
	last := tokens[len(tokens)-1]
	if secretFinalTokens[last] {
		return true
	}
	if last == "key" && len(tokens) >= 2 {
		for _, tok := range tokens[:len(tokens)-1] {
			if secretKeyPrefixes[tok] {
				return true
			}
		}
	}
	return false
}

func isSafePlaceholder(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return true
	}

	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
		inner := v[2 : len(v)-1]
		// Непустой дефолт в ${VAR:-default} считаем зашитым паролем.
		if idx := strings.Index(inner, ":-"); idx >= 0 {
			return strings.TrimSpace(inner[idx+2:]) == ""
		}
		if idx := strings.Index(inner, "-"); idx >= 0 {
			return strings.TrimSpace(inner[idx+1:]) == ""
		}
		return true
	}

	lower := strings.ToLower(v)
	return strings.HasPrefix(v, "{{") ||
		strings.HasPrefix(v, "$2a$") ||
		strings.HasPrefix(v, "$2b$") ||
		strings.HasPrefix(v, "$2y$") ||
		strings.HasPrefix(v, "$argon2") ||
		strings.HasPrefix(v, "$6$") ||
		strings.HasPrefix(lower, "env:") ||
		strings.HasPrefix(lower, "vault:") ||
		strings.HasPrefix(lower, "secret:") ||
		strings.HasPrefix(lower, "file:")
}
