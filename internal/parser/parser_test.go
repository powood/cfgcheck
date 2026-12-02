package parser_test

import (
	"errors"
	"testing"

	"github.com/powood/cfgcheck/internal/parser"
)

type stubParser struct{}

func (stubParser) Parse(data []byte) (any, error) {
	return map[string]any{"custom": string(data)}, nil
}

func TestRegistryParse(t *testing.T) {
	reg := parser.NewRegistry()

	tests := []struct {
		name     string
		filename string
		input    string
		wantErr  error
		anyErr   bool
	}{
		{
			name:     "valid json file",
			filename: "config.json",
			input:    `{"log": {"level": "debug"}}`,
		},
		{
			name:     "valid yaml file",
			filename: "config.yaml",
			input:    "log:\n  level: debug\n",
		},
		{
			name:     "multi-document yaml parses all documents",
			filename: "multi.yaml",
			input:    "version: 1\n---\nlog:\n  level: debug\n",
		},
		{
			name:     "valid uppercase YML extension",
			filename: "APP.YML",
			input:    "debug: true\n",
		},
		{
			name:     "stdin autodetects json",
			filename: "",
			input:    `{"debug": true}`,
		},
		{
			name:     "stdin autodetects yaml",
			filename: "",
			input:    "storage:\n  digest-algorithm: MD5\n",
		},
		{
			name:     "empty input returns ErrEmptyConfig",
			filename: "config.yaml",
			input:    "   \n\t  ",
			wantErr:  parser.ErrEmptyConfig,
		},
		{
			name:     "comments-only yaml returns ErrEmptyConfig",
			filename: "config.yaml",
			input:    "# just a comment\n",
			wantErr:  parser.ErrEmptyConfig,
		},
		{
			name:     "null json returns ErrEmptyConfig",
			filename: "config.json",
			input:    "null",
			wantErr:  parser.ErrEmptyConfig,
		},
		{
			name:     "unsupported extension",
			filename: "config.toml",
			input:    "debug = true",
			wantErr:  parser.ErrUnsupportedFormat,
		},
		{
			name:     "invalid json syntax",
			filename: "broken.json",
			input:    `{"debug": `,
			anyErr:   true,
		},
		{
			name:     "invalid yaml syntax",
			filename: "broken.yaml",
			input:    "a: [1, 2\n",
			anyErr:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := reg.Parse([]byte(tc.input), tc.filename)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error %v, got %v", tc.wantErr, err)
				}
				return
			}
			if tc.anyErr {
				if err == nil {
					t.Fatalf("expected error, got nil (result=%v)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got == nil {
				t.Fatal("expected non-nil parsed tree")
			}
		})
	}
}

func TestRegistryExtensibilityAndIsSupported(t *testing.T) {
	reg := parser.NewRegistry()

	if !reg.IsSupported("app.yaml") || !reg.IsSupported("APP.JSON") || !reg.IsSupported("cfg.yml") {
		t.Fatal("expected json/yaml/yml to be supported")
	}
	if reg.IsSupported("notes.txt") {
		t.Fatal("expected .txt to be unsupported")
	}

	reg.Register(".custom", stubParser{})
	if !reg.IsSupported("file.custom") {
		t.Fatal("expected custom extension to be supported after Register")
	}
	res, err := reg.Parse([]byte("hello"), "file.custom")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	m, ok := res.(map[string]any)
	if !ok || m["custom"] != "hello" {
		t.Fatalf("unexpected custom parse result: %#v", res)
	}
}
