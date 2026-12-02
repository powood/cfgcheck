package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	cfgcheckv1 "github.com/powood/cfgcheck/api/gen/cfgcheck/v1"
	"github.com/powood/cfgcheck/internal/analyzer"
	"github.com/powood/cfgcheck/internal/parser"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"
)

type GRPCServer struct {
	cfgcheckv1.UnimplementedAnalyzerServiceServer
	registry *parser.Registry
	analyzer *analyzer.Analyzer
	logger   *slog.Logger
}

func NewGRPC(reg *parser.Registry, eng *analyzer.Analyzer, logger *slog.Logger) *GRPCServer {
	if logger == nil {
		logger = slog.Default()
	}
	return &GRPCServer{
		registry: reg,
		analyzer: eng,
		logger:   logger,
	}
}

func (s *GRPCServer) Analyze(_ context.Context, req *cfgcheckv1.AnalyzeRequest) (*cfgcheckv1.AnalyzeResponse, error) {
	content := req.GetContent()
	if len(content) > maxBodyBytes {
		return nil, status.Error(codes.InvalidArgument, "request content exceeds 10 MiB limit")
	}

	filenameHint := ""
	if f := strings.ToLower(strings.TrimSpace(req.GetFormat())); f != "" {
		if !strings.HasPrefix(f, ".") {
			f = "." + f
		}
		filenameHint = "request" + f
	}

	tree, err := s.registry.Parse(content, filenameHint)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "parse config: %v", err)
	}

	findings := s.analyzer.Analyze(tree)
	pbFindings := make([]*cfgcheckv1.Finding, 0, len(findings))
	for _, f := range findings {
		pbFindings = append(pbFindings, &cfgcheckv1.Finding{
			Severity:       string(f.Severity),
			Rule:           f.Rule,
			Path:           f.Path,
			Message:        f.Message,
			Recommendation: f.Recommendation,
		})
	}

	return &cfgcheckv1.AnalyzeResponse{Findings: pbFindings}, nil
}

func (s *GRPCServer) NewEngine() *grpc.Server {
	grpcSrv := grpc.NewServer(grpc.MaxRecvMsgSize(maxBodyBytes))
	cfgcheckv1.RegisterAnalyzerServiceServer(grpcSrv, s)
	reflection.Register(grpcSrv)
	return grpcSrv
}

func (s *GRPCServer) Run(ctx context.Context, addr string) error {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("grpc listen %s: %w", addr, err)
	}

	grpcSrv := s.NewEngine()
	errCh := make(chan error, 1)

	go func() {
		s.logger.Info("grpc server started", slog.String("addr", addr))
		if err := grpcSrv.Serve(lis); err != nil {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		s.logger.Info("shutting down grpc server")
		stopped := make(chan struct{})
		go func() {
			grpcSrv.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(shutdownTimeout):
			grpcSrv.Stop()
		}
		return nil
	}
}
