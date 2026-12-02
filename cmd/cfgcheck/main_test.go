package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCLI(t *testing.T) {
	tmpDir := t.TempDir()

	insecureFile := filepath.Join(tmpDir, "insecure.yaml")
	if err := os.WriteFile(insecureFile, []byte("storage:\n  digest-algorithm: MD5\n"), 0o600); err != nil {
		t.Fatalf("write insecure file: %v", err)
	}

	secureFile := filepath.Join(tmpDir, "secure.json")
	if err := os.WriteFile(secureFile, []byte(`{"log":{"level":"info"}}`), 0o600); err != nil {
		t.Fatalf("write secure file: %v", err)
	}

	subDir := filepath.Join(tmpDir, "nested")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	nestedFile := filepath.Join(subDir, "app.yml")
	if err := os.WriteFile(nestedFile, []byte("log:\n  level: debug\n"), 0o600); err != nil {
		t.Fatalf("write nested file: %v", err)
	}

	tests := []struct {
		name         string
		args         []string
		stdin        string
		wantExitCode int
		wantOutSub   string
	}{
		{
			name:         "insecure file returns exit code 1",
			args:         []string{insecureFile},
			wantExitCode: 1,
			wantOutSub:   "MD5",
		},
		{
			name:         "silent flag after path returns exit code 0",
			args:         []string{insecureFile, "-s"},
			wantExitCode: 0,
			wantOutSub:   "MD5",
		},
		{
			name:         "silent long flag before path returns exit code 0",
			args:         []string{"--silent", insecureFile},
			wantExitCode: 0,
			wantOutSub:   "MD5",
		},
		{
			name:         "secure file returns exit code 0",
			args:         []string{secureFile},
			wantExitCode: 0,
			wantOutSub:   "проблем не найдено",
		},
		{
			name:         "stdin insecure JSON returns exit code 1",
			args:         []string{"--stdin"},
			stdin:        `{"log":{"level":"debug"}}`,
			wantExitCode: 1,
			wantOutSub:   "LOW [log.level]",
		},
		{
			name:         "stdin silent returns exit code 0",
			args:         []string{"--stdin", "--silent"},
			stdin:        `{"log":{"level":"debug"}}`,
			wantExitCode: 0,
			wantOutSub:   "LOW [log.level]",
		},
		{
			name:         "recursive directory scan finds nested issues",
			args:         []string{tmpDir},
			wantExitCode: 1,
			wantOutSub:   "LOW [log.level]",
		},
		{
			name:         "help flag returns 0",
			args:         []string{"--help"},
			wantExitCode: 0,
			wantOutSub:   "Использование:",
		},
		{
			name:         "missing args returns exit code 2",
			args:         []string{},
			wantExitCode: 2,
		},
		{
			name:         "conflicting stdin and path returns exit code 2",
			args:         []string{"--stdin", insecureFile},
			wantExitCode: 2,
		},
		{
			name:         "nonexistent file returns exit code 2",
			args:         []string{filepath.Join(tmpDir, "missing.yaml")},
			wantExitCode: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(tc.stdin), &stdout, &stderr)
			if code != tc.wantExitCode {
				t.Fatalf("exit code = %d, want %d\nstdout: %s\nstderr: %s", code, tc.wantExitCode, stdout.String(), stderr.String())
			}
			if tc.wantOutSub != "" && !strings.Contains(stdout.String(), tc.wantOutSub) {
				t.Fatalf("stdout %q does not contain %q", stdout.String(), tc.wantOutSub)
			}
		})
	}
}

func TestRunCLIBrokenFileInDirFailsClosed(t *testing.T) {
	brokenDir := t.TempDir()
	brokenFile := filepath.Join(brokenDir, "broken.yaml")
	if err := os.WriteFile(brokenFile, []byte("a: [1, 2\n"), 0o600); err != nil {
		t.Fatalf("write broken file: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{brokenDir}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit code 2 for broken file in dir, got %d (stderr=%s)", code, stderr.String())
	}
}
