package rules

import (
	"fmt"
	"strings"

	"github.com/powood/cfgcheck/internal/analyzer"
)

var weakAlgorithms = map[string]string{
	"md4":     "SHA-256 или SHA-3",
	"md5":     "SHA-256 или SHA-3 (для паролей — Argon2id/bcrypt)",
	"sha1":    "SHA-256 или SHA-3",
	"sha-1":   "SHA-256 или SHA-3",
	"des":     "AES-256-GCM",
	"3des":    "AES-256-GCM",
	"rc4":     "AES-256-GCM или ChaCha20-Poly1305",
	"ecb":     "AES-256-GCM",
	"aes-ecb": "AES-256-GCM",
	"sslv2":   "TLS 1.2 или TLS 1.3",
	"sslv3":   "TLS 1.2 или TLS 1.3",
	"tlsv1":   "TLS 1.2 или TLS 1.3",
	"tls1.0":  "TLS 1.2 или TLS 1.3",
	"tlsv1.0": "TLS 1.2 или TLS 1.3",
	"tls1.1":  "TLS 1.2 или TLS 1.3",
	"tlsv1.1": "TLS 1.2 или TLS 1.3",
}

type WeakCryptoRule struct{}

func (WeakCryptoRule) Name() string {
	return "weak-crypto"
}

func (r WeakCryptoRule) Check(entry analyzer.Entry) *analyzer.Finding {
	raw, ok := entry.Value.(string)
	if !ok {
		return nil
	}
	val := strings.ToLower(strings.TrimSpace(raw))
	if val == "" {
		return nil
	}

	if rec, found := weakAlgorithms[val]; found {
		return weakCryptoFinding(r.Name(), entry.Path, raw, rec)
	}

	tokens := strings.FieldsFunc(val, func(c rune) bool {
		return c == ' ' || c == ',' || c == ';' || c == '/' || c == ':' || c == '-' || c == '_'
	})
	for _, tok := range tokens {
		if rec, found := weakAlgorithms[tok]; found {
			return weakCryptoFinding(r.Name(), entry.Path, raw, rec)
		}
	}

	return nil
}

func weakCryptoFinding(ruleName, path, raw, rec string) *analyzer.Finding {
	return &analyzer.Finding{
		Severity:       analyzer.SeverityHigh,
		Rule:           ruleName,
		Path:           path,
		Message:        fmt.Sprintf("слишком слабый алгоритм - %s", raw),
		Recommendation: fmt.Sprintf("Замените его на более безопасный (%s).", rec),
	}
}
