package rules_test

import (
	"io/fs"
	"testing"

	"github.com/powood/cfgcheck/internal/analyzer"
	"github.com/powood/cfgcheck/internal/rules"
)

func TestDebugRule(t *testing.T) {
	rule := rules.DebugRule{}

	tests := []struct {
		name    string
		entry   analyzer.Entry
		wantSev analyzer.Severity
	}{
		{
			name:    "log level debug is LOW",
			entry:   analyzer.Entry{Path: "log.level", Key: "level", Value: "debug"},
			wantSev: analyzer.SeverityLow,
		},
		{
			name:    "log level trace is LOW",
			entry:   analyzer.Entry{Path: "logging.level", Key: "level", Value: "TRACE"},
			wantSev: analyzer.SeverityLow,
		},
		{
			name:    "login.mode debug is MEDIUM not logging",
			entry:   analyzer.Entry{Path: "login.mode", Key: "mode", Value: "debug"},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "nested debug.enabled true is MEDIUM",
			entry:   analyzer.Entry{Path: "debug.enabled", Key: "enabled", Value: true},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "bool debug true is MEDIUM",
			entry:   analyzer.Entry{Path: "server.debug", Key: "debug", Value: true},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "int debug 1 is MEDIUM",
			entry:   analyzer.Entry{Path: "server.debug", Key: "debug", Value: 1},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "string debug_mode on is MEDIUM",
			entry:   analyzer.Entry{Path: "debug_mode", Key: "debug_mode", Value: "on"},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "disable_debug true is safe",
			entry:   analyzer.Entry{Path: "server.disable_debug", Key: "disable_debug", Value: true},
			wantSev: "",
		},
		{
			name:    "bool debug false is safe",
			entry:   analyzer.Entry{Path: "server.debug", Key: "debug", Value: false},
			wantSev: "",
		},
		{
			name:    "log level info is safe",
			entry:   analyzer.Entry{Path: "log.level", Key: "level", Value: "info"},
			wantSev: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rule.Check(tc.entry)
			assertSeverity(t, got, tc.wantSev)
		})
	}
}

func TestPlaintextPasswordRule(t *testing.T) {
	rule := rules.PlaintextPasswordRule{}

	tests := []struct {
		name    string
		entry   analyzer.Entry
		wantSev analyzer.Severity
	}{
		{
			name:    "plaintext password",
			entry:   analyzer.Entry{Path: "db.password", Key: "password", Value: "qwerty123"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "kebab-case api-key",
			entry:   analyzer.Entry{Path: "auth.api-key", Key: "api-key", Value: "sk-live-98765"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "kebab-case private-key",
			entry:   analyzer.Entry{Path: "auth.private-key", Key: "private-key", Value: "MIIEowIBAAK"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "camelCase jwtSecret",
			entry:   analyzer.Entry{Path: "auth.jwtSecret", Key: "jwtSecret", Value: "my-secret"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "env placeholder with hardcoded default is HIGH",
			entry:   analyzer.Entry{Path: "db.password", Key: "password", Value: "${DB_PASSWORD:-qwerty}"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "password starting with dollar sign is caught",
			entry:   analyzer.Entry{Path: "db.password", Key: "password", Value: "$uperSecret"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "password inside DSN URL",
			entry:   analyzer.Entry{Path: "db.dsn", Key: "dsn", Value: "postgres://admin:secret@localhost:5432/app"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "kebab-case password-file is safe",
			entry:   analyzer.Entry{Path: "db.password-file", Key: "password-file", Value: "/run/secrets/db"},
			wantSev: "",
		},
		{
			name:    "oauth token_url is safe",
			entry:   analyzer.Entry{Path: "oauth.token_url", Key: "token_url", Value: "https://auth.example.com/token"},
			wantSev: "",
		},
		{
			name:    "oauth token_ttl is safe",
			entry:   analyzer.Entry{Path: "oauth.token_ttl", Key: "token_ttl", Value: "1h"},
			wantSev: "",
		},
		{
			name:    "k8s secret_name is safe",
			entry:   analyzer.Entry{Path: "oauth.secret_name", Key: "secret_name", Value: "my-k8s-secret"},
			wantSev: "",
		},
		{
			name:    "env placeholder without default is safe",
			entry:   analyzer.Entry{Path: "db.password", Key: "password", Value: "${DB_PASSWORD}"},
			wantSev: "",
		},
		{
			name:    "bcrypt hash is safe",
			entry:   analyzer.Entry{Path: "admin.password", Key: "password", Value: "$2a$10$abcdefghijklmnopqrstuv"},
			wantSev: "",
		},
		{
			name:    "DSN with env placeholder is safe",
			entry:   analyzer.Entry{Path: "db.dsn", Key: "dsn", Value: "postgres://admin:${DB_PASS}@localhost:5432/app"},
			wantSev: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rule.Check(tc.entry)
			assertSeverity(t, got, tc.wantSev)
		})
	}
}

func TestWildcardBindRule(t *testing.T) {
	rule := rules.WildcardBindRule{}

	tests := []struct {
		name    string
		entry   analyzer.Entry
		wantSev analyzer.Severity
	}{
		{
			name:    "0.0.0.0 without restrictions",
			entry:   analyzer.Entry{Path: "server.host", Key: "host", Value: "0.0.0.0"},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "Go-style :8080 without restrictions",
			entry:   analyzer.Entry{Path: "server.addr", Key: "addr", Value: ":8080"},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "0.0.0.0 with firewall disabled still flagged",
			entry:   analyzer.Entry{Path: "server.host", Key: "host", Value: "0.0.0.0", Siblings: map[string]any{"firewall": "disabled"}},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "0.0.0.0 with allowed_ips 0.0.0.0/0 still flagged",
			entry:   analyzer.Entry{Path: "server.host", Key: "host", Value: "0.0.0.0", Siblings: map[string]any{"allowed_ips": []any{"0.0.0.0/0"}}},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name: "0.0.0.0 with real allowed_ips restriction is safe",
			entry: analyzer.Entry{
				Path:     "server.host",
				Key:      "host",
				Value:    "0.0.0.0",
				Siblings: map[string]any{"allowed_ips": []any{"10.0.0.1"}},
			},
			wantSev: "",
		},
		{
			name:    "10.0.0.0 does not false-positive",
			entry:   analyzer.Entry{Path: "server.host", Key: "host", Value: "10.0.0.0"},
			wantSev: "",
		},
		{
			name:    "127.0.0.1 is safe",
			entry:   analyzer.Entry{Path: "server.host", Key: "host", Value: "127.0.0.1:8080"},
			wantSev: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rule.Check(tc.entry)
			assertSeverity(t, got, tc.wantSev)
		})
	}
}

func TestDisabledTLSRule(t *testing.T) {
	rule := rules.DisabledTLSRule{}

	tests := []struct {
		name    string
		entry   analyzer.Entry
		wantSev analyzer.Severity
	}{
		{
			name:    "tls.enabled false",
			entry:   analyzer.Entry{Path: "server.tls.enabled", Key: "enabled", Value: false},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "kebab skip-verify true",
			entry:   analyzer.Entry{Path: "client.skip-verify", Key: "skip-verify", Value: true},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "Node rejectUnauthorized false",
			entry:   analyzer.Entry{Path: "http.rejectUnauthorized", Key: "rejectUnauthorized", Value: false},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "sslmode disable",
			entry:   analyzer.Entry{Path: "db.sslmode", Key: "sslmode", Value: "disable"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "MySQL DSN with tls=skip-verify",
			entry:   analyzer.Entry{Path: "db.dsn", Key: "dsn", Value: "user@tcp(db)/app?tls=skip-verify"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "Spring server.ssl.client-auth none is safe (mTLS off, TLS on)",
			entry:   analyzer.Entry{Path: "server.ssl.client-auth", Key: "client-auth", Value: "none"},
			wantSev: "",
		},
		{
			name:    "https_redirect enabled false is safe",
			entry:   analyzer.Entry{Path: "features.https_redirect.enabled", Key: "enabled", Value: false},
			wantSev: "",
		},
		{
			name:    "tls.enabled true is safe",
			entry:   analyzer.Entry{Path: "server.tls.enabled", Key: "enabled", Value: true},
			wantSev: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rule.Check(tc.entry)
			assertSeverity(t, got, tc.wantSev)
		})
	}
}

func TestWidePermissionsRule(t *testing.T) {
	rule := rules.WidePermissionsRule{}

	tests := []struct {
		name    string
		entry   analyzer.Entry
		wantSev analyzer.Severity
	}{
		{
			name:    "CORS wildcard",
			entry:   analyzer.Entry{Path: "cors.allow_origins[0]", Key: "allow_origins", Value: "*"},
			wantSev: analyzer.SeverityMedium,
		},
		{
			name:    "wildcard role is HIGH",
			entry:   analyzer.Entry{Path: "auth.role", Key: "role", Value: "*"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "chmod 0776 string is caught",
			entry:   analyzer.Entry{Path: "storage.chmod", Key: "chmod", Value: "0776"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "0o666 string is caught",
			entry:   analyzer.Entry{Path: "storage.file_mode", Key: "file_mode", Value: "0o666"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "octal 0777 parsed by YAML as int 511",
			entry:   analyzer.Entry{Path: "storage.file_mode", Key: "file_mode", Value: 511},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "log_mode all does not false-positive",
			entry:   analyzer.Entry{Path: "log.log_mode", Key: "log_mode", Value: "all"},
			wantSev: "",
		},
		{
			name:    "chmod 0600 is safe",
			entry:   analyzer.Entry{Path: "storage.chmod", Key: "chmod", Value: "0600"},
			wantSev: "",
		},
		{
			name:    "octal 0640 parsed by YAML as int 416 is safe",
			entry:   analyzer.Entry{Path: "storage.file_mode", Key: "file_mode", Value: 0o640},
			wantSev: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rule.Check(tc.entry)
			assertSeverity(t, got, tc.wantSev)
		})
	}
}

func TestWeakCryptoRule(t *testing.T) {
	rule := rules.WeakCryptoRule{}

	tests := []struct {
		name    string
		entry   analyzer.Entry
		wantSev analyzer.Severity
	}{
		{
			name:    "MD5",
			entry:   analyzer.Entry{Path: "storage.digest-algorithm", Key: "digest-algorithm", Value: "MD5"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "aes-128-ecb token match",
			entry:   analyzer.Entry{Path: "crypto.cipher", Key: "cipher", Value: "aes-128-ecb"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "nginx ssl_protocols with TLSv1",
			entry:   analyzer.Entry{Path: "nginx.ssl_protocols", Key: "ssl_protocols", Value: "TLSv1 TLSv1.2"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "hmac-sha1 token match",
			entry:   analyzer.Entry{Path: "auth.mac", Key: "mac", Value: "hmac-sha1"},
			wantSev: analyzer.SeverityHigh,
		},
		{
			name:    "description text does not false-positive on des",
			entry:   analyzer.Entry{Path: "app.description", Key: "description", Value: "desktop service"},
			wantSev: "",
		},
		{
			name:    "SHA-256 is safe",
			entry:   analyzer.Entry{Path: "storage.digest-algorithm", Key: "digest-algorithm", Value: "SHA-256"},
			wantSev: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rule.Check(tc.entry)
			assertSeverity(t, got, tc.wantSev)
		})
	}
}

func TestCheckFileMode(t *testing.T) {
	tests := []struct {
		name       string
		mode       fs.FileMode
		hasSecrets bool
		wantSev    analyzer.Severity
	}{
		{name: "0600 safe", mode: 0o600, hasSecrets: true, wantSev: ""},
		{name: "0640 safe", mode: 0o640, hasSecrets: true, wantSev: ""},
		{name: "0644 without secrets is safe (normal git clone)", mode: 0o644, hasSecrets: false, wantSev: ""},
		{name: "0644 with secrets is MEDIUM", mode: 0o644, hasSecrets: true, wantSev: analyzer.SeverityMedium},
		{name: "0664 group writable is HIGH", mode: 0o664, hasSecrets: false, wantSev: analyzer.SeverityHigh},
		{name: "0777 world writable is HIGH", mode: 0o777, hasSecrets: false, wantSev: analyzer.SeverityHigh},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rules.CheckFileMode("config.yaml", tc.mode, tc.hasSecrets)
			assertSeverity(t, got, tc.wantSev)
		})
	}
}

func assertSeverity(t *testing.T, got *analyzer.Finding, want analyzer.Severity) {
	t.Helper()
	if want == "" {
		if got != nil {
			t.Fatalf("expected no finding, got %+v", got)
		}
		return
	}
	if got == nil {
		t.Fatalf("expected finding with severity %s, got nil", want)
	}
	if got.Severity != want {
		t.Fatalf("severity = %s, want %s (finding=%+v)", got.Severity, want, got)
	}
}
