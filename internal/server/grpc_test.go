package server_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"

	cfgcheckv1 "github.com/powood/cfgcheck/api/gen/cfgcheck/v1"
	"github.com/powood/cfgcheck/internal/analyzer"
	"github.com/powood/cfgcheck/internal/parser"
	"github.com/powood/cfgcheck/internal/rules"
	"github.com/powood/cfgcheck/internal/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func startBufconnGRPC(t *testing.T) cfgcheckv1.AnalyzerServiceClient {
	t.Helper()

	lis := bufconn.Listen(1 << 20)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := server.NewGRPC(parser.NewRegistry(), analyzer.New(rules.DefaultRules()...), logger)
	grpcSrv := svc.NewEngine()

	go func() {
		_ = grpcSrv.Serve(lis)
	}()
	t.Cleanup(func() {
		grpcSrv.GracefulStop()
		_ = lis.Close()
	})

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return lis.Dial()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc dial bufconn: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	return cfgcheckv1.NewAnalyzerServiceClient(conn)
}

func TestGRPCAnalyze(t *testing.T) {
	client := startBufconnGRPC(t)
	ctx := context.Background()

	tests := []struct {
		name      string
		req       *cfgcheckv1.AnalyzeRequest
		wantCode  codes.Code
		wantCount int
	}{
		{
			name: "insecure yaml returns findings",
			req: &cfgcheckv1.AnalyzeRequest{
				Content: []byte("log:\n  level: debug\nstorage:\n  digest-algorithm: MD5\n"),
				Format:  "yaml",
			},
			wantCode:  codes.OK,
			wantCount: 2,
		},
		{
			name: "secure json returns zero findings",
			req: &cfgcheckv1.AnalyzeRequest{
				Content: []byte(`{"log":{"level":"info"},"database":{"password":"${DB_PASS}"}}`),
			},
			wantCode:  codes.OK,
			wantCount: 0,
		},
		{
			name: "empty content returns InvalidArgument",
			req: &cfgcheckv1.AnalyzeRequest{
				Content: []byte("   "),
			},
			wantCode: codes.InvalidArgument,
		},
		{
			name: "invalid json returns InvalidArgument",
			req: &cfgcheckv1.AnalyzeRequest{
				Content: []byte(`{"broken":`),
				Format:  "json",
			},
			wantCode: codes.InvalidArgument,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := client.Analyze(ctx, tc.req)
			if tc.wantCode != codes.OK {
				if status.Code(err) != tc.wantCode {
					t.Fatalf("code = %v, want %v (err=%v)", status.Code(err), tc.wantCode, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(resp.GetFindings()) != tc.wantCount {
				t.Fatalf("findings count = %d, want %d (%+v)", len(resp.GetFindings()), tc.wantCount, resp.GetFindings())
			}
		})
	}
}
