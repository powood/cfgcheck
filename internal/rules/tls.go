package rules

import (
	"strings"

	"github.com/powood/cfgcheck/internal/analyzer"
)

type DisabledTLSRule struct{}

func (DisabledTLSRule) Name() string {
	return "disabled-tls"
}

func (r DisabledTLSRule) Check(entry analyzer.Entry) *analyzer.Finding {
	key := normalizeKey(entry.Key)
	parent := parentSegment(entry.Path)

	// Пропускаем настройки mTLS (client_auth) и HTTP-редиректов.
	if strings.Contains(key, "client_auth") || strings.Contains(parent, "client_auth") ||
		strings.Contains(key, "redirect") || strings.Contains(parent, "redirect") {
		return nil
	}

	isTLSKey := key == "tls" || key == "ssl" || key == "https" ||
		key == "use_tls" || key == "use_ssl" || key == "sslmode" || key == "ssl_mode" ||
		strings.Contains(key, "verify_tls") || strings.Contains(key, "verify_ssl") || strings.Contains(key, "verify_cert")

	isTLSParent := parent == "tls" || parent == "ssl" || parent == "https"
	isTLSContext := isTLSKey || (isTLSParent && (key == "enabled" || key == "enable" || key == "verify" || key == "mode"))

	isInsecureKey := strings.Contains(key, "insecure") ||
		strings.Contains(key, "skip_verify") ||
		strings.Contains(key, "skip_tls") ||
		strings.Contains(key, "disable_tls") ||
		strings.Contains(key, "no_tls")

	switch v := entry.Value.(type) {
	case bool:
		if v && isInsecureKey {
			return tlsFinding(r.Name(), entry.Path, "отключена проверка TLS-сертификатов")
		}
		if !v && (isTLSContext || key == "reject_unauthorized") {
			return tlsFinding(r.Name(), entry.Path, "отключён TLS или проверка сертификатов")
		}

	case string:
		val := strings.ToLower(strings.TrimSpace(v))
		if strings.Contains(val, "sslmode=disable") || strings.Contains(val, "tls=skip-verify") || strings.Contains(val, "tls=false") {
			return tlsFinding(r.Name(), entry.Path, "отключён TLS или проверка сертификатов в строке подключения")
		}
		if isInsecureKey && (val == "true" || val == "1" || val == "yes") {
			return tlsFinding(r.Name(), entry.Path, "отключена проверка TLS-сертификатов")
		}
		if isTLSContext && (val == "disable" || val == "disabled" || val == "false" || val == "off" || val == "none") {
			return tlsFinding(r.Name(), entry.Path, "отключён TLS или проверка сертификатов")
		}
	}

	return nil
}

func tlsFinding(ruleName, path, msg string) *analyzer.Finding {
	return &analyzer.Finding{
		Severity:       analyzer.SeverityHigh,
		Rule:           ruleName,
		Path:           path,
		Message:        msg,
		Recommendation: "Включите TLS 1.2/1.3 и проверку сертификатов (verify / sslmode=require).",
	}
}
