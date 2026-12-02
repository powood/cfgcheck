package rules

import (
	"fmt"
	"io/fs"
	"os"
	"runtime"

	"github.com/powood/cfgcheck/internal/analyzer"
)

// CheckFilePermissions проверяет POSIX-права файла через os.Stat (на Windows не применяется).
func CheckFilePermissions(path string, hasSecrets bool) (*analyzer.Finding, error) {
	if runtime.GOOS == "windows" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	return CheckFileMode(path, info.Mode(), hasSecrets), nil
}

func CheckFileMode(path string, mode fs.FileMode, hasSecrets bool) *analyzer.Finding {
	perm := mode.Perm()
	if perm&0o022 != 0 {
		return &analyzer.Finding{
			Severity:       analyzer.SeverityHigh,
			Rule:           "file-permissions",
			Path:           path,
			Message:        fmt.Sprintf("слишком широкие права на файл конфигурации (%04o): доступна запись группе или всем пользователям", perm),
			Recommendation: "Ограничьте права доступа к файлу до 0600 (chmod 600).",
		}
	}
	if perm&0o004 != 0 && hasSecrets {
		return &analyzer.Finding{
			Severity:       analyzer.SeverityMedium,
			Rule:           "file-permissions",
			Path:           path,
			Message:        fmt.Sprintf("файл с секретами доступен на чтение всем пользователям системы (%04o)", perm),
			Recommendation: "Ограничьте права доступа до 0600 или 0640 (chmod 600).",
		}
	}
	return nil
}
