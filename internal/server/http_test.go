package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/powood/cfgcheck/internal/analyzer"
	"github.com/powood/cfgcheck/internal/parser"
	"github.com/powood/cfgcheck/internal/rules"
	"github.com/powood/cfgcheck/internal/server"
)

func newTestServer() *server.Server {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return server.New(parser.NewRegistry(), analyzer.New(rules.DefaultRules()...), logger)
}

func TestHealthz(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func TestAnalyzeEndpoint(t *testing.T) {
	srv := newTestServer()

	tests := []struct {
		name        string
		target      string
		contentType string
		body        string
		wantStatus  int
		wantCount   int
	}{
		{
			name:        "insecure json returns findings array",
			target:      "/api/v1/analyze",
			contentType: "application/json",
			body:        `{"log":{"level":"debug"},"storage":{"digest-algorithm":"MD5"}}`,
			wantStatus:  http.StatusOK,
			wantCount:   2,
		},
		{
			name:        "secure json returns empty JSON array []",
			target:      "/api/v1/analyze",
			contentType: "application/json",
			body:        `{"log":{"level":"info"},"database":{"password":"${DB_PASS}"}}`,
			wantStatus:  http.StatusOK,
			wantCount:   0,
		},
		{
			name:        "yaml with query format hint",
			target:      "/api/v1/analyze?format=yaml",
			contentType: "text/plain",
			body:        "server:\n  tls:\n    enabled: false\n",
			wantStatus:  http.StatusOK,
			wantCount:   1,
		},
		{
			name:        "yaml autodetected without header",
			target:      "/api/v1/analyze",
			contentType: "",
			body:        "storage:\n  digest-algorithm: SHA1\n",
			wantStatus:  http.StatusOK,
			wantCount:   1,
		},
		{
			name:        "empty body returns 400",
			target:      "/api/v1/analyze",
			contentType: "application/json",
			body:        "   ",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "invalid json returns 400",
			target:      "/api/v1/analyze",
			contentType: "application/json",
			body:        `{"broken": `,
			wantStatus:  http.StatusBadRequest,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.target, bytes.NewBufferString(tc.body))
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}

			if tc.wantStatus != http.StatusOK {
				return
			}

			if tc.wantCount == 0 && strings.TrimSpace(rec.Body.String()) != "[]" {
				t.Fatalf("expected JSON [], got %q", rec.Body.String())
			}

			var got []analyzer.Finding
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("failed to decode response JSON: %v (body=%s)", err, rec.Body.String())
			}
			if len(got) != tc.wantCount {
				t.Fatalf("findings count = %d, want %d (%+v)", len(got), tc.wantCount, got)
			}
		})
	}
}

func TestServerGracefulShutdown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	srv := newTestServer()
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx, addr)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean shutdown, got error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}
