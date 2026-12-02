package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/powood/cfgcheck/internal/analyzer"
	"github.com/powood/cfgcheck/internal/parser"
	"github.com/powood/cfgcheck/internal/report"
	"github.com/powood/cfgcheck/internal/rules"
	"github.com/powood/cfgcheck/internal/server"
)

const maxConfigBytes = 10 << 20 // 10 MiB

type cliOptions struct {
	targetPath string
	serveAddr  string
	grpcAddr   string
	silent     bool
	useStdin   bool
	showHelp   bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "ошибка аргументов: %v\n", err)
		printUsage(stderr)
		return 2
	}
	if opts.showHelp {
		printUsage(stdout)
		return 0
	}

	reg := parser.NewRegistry()
	eng := analyzer.New(rules.DefaultRules()...)

	if opts.serveAddr != "" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		logger := slog.New(slog.NewTextHandler(stderr, nil))
		srv := server.New(reg, eng, logger)
		if err := srv.Run(ctx, opts.serveAddr); err != nil {
			fmt.Fprintf(stderr, "ошибка HTTP-сервера: %v\n", err)
			return 2
		}
		return 0
	}

	if opts.grpcAddr != "" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		logger := slog.New(slog.NewTextHandler(stderr, nil))
		srv := server.NewGRPC(reg, eng, logger)
		if err := srv.Run(ctx, opts.grpcAddr); err != nil {
			fmt.Fprintf(stderr, "ошибка gRPC-сервера: %v\n", err)
			return 2
		}
		return 0
	}

	var totalFindings int

	if opts.useStdin {
		data, err := readLimited(stdin, maxConfigBytes)
		if err != nil {
			fmt.Fprintf(stderr, "ошибка чтения stdin: %v\n", err)
			return 2
		}
		findings, err := analyzeBytes(reg, eng, data, "")
		if err != nil {
			fmt.Fprintf(stderr, "ошибка анализа stdin: %v\n", err)
			return 2
		}
		totalFindings += len(findings)
		if err := report.PrintText(stdout, "stdin", findings); err != nil {
			fmt.Fprintf(stderr, "ошибка вывода: %v\n", err)
			return 2
		}
	} else {
		info, err := os.Stat(opts.targetPath)
		if err != nil {
			fmt.Fprintf(stderr, "ошибка доступа к %s: %v\n", opts.targetPath, err)
			return 2
		}

		if info.IsDir() {
			count, err := analyzeDir(reg, eng, opts.targetPath, stdout, stderr)
			if err != nil {
				fmt.Fprintf(stderr, "ошибка обхода директории: %v\n", err)
				return 2
			}
			totalFindings += count
		} else {
			findings, err := analyzeFile(reg, eng, opts.targetPath)
			if err != nil {
				fmt.Fprintf(stderr, "ошибка анализа %s: %v\n", opts.targetPath, err)
				return 2
			}
			totalFindings += len(findings)
			if err := report.PrintText(stdout, opts.targetPath, findings); err != nil {
				fmt.Fprintf(stderr, "ошибка вывода: %v\n", err)
				return 2
			}
		}
	}

	if totalFindings > 0 && !opts.silent {
		return 1
	}
	return 0
}

func analyzeBytes(reg *parser.Registry, eng *analyzer.Analyzer, data []byte, filename string) ([]analyzer.Finding, error) {
	tree, err := reg.Parse(data, filename)
	if err != nil {
		return nil, err
	}
	return eng.Analyze(tree), nil
}

func analyzeFile(reg *parser.Registry, eng *analyzer.Analyzer, path string) ([]analyzer.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := readLimited(f, maxConfigBytes)
	if err != nil {
		return nil, err
	}

	findings, err := analyzeBytes(reg, eng, data, path)
	if err != nil {
		return nil, err
	}

	hasSecrets := false
	for _, f := range findings {
		if f.Rule == "plaintext-password" {
			hasSecrets = true
			break
		}
	}
	permFinding, err := rules.CheckFilePermissions(path, hasSecrets)
	if err != nil {
		return nil, err
	}
	if permFinding != nil {
		findings = append(findings, *permFinding)
	}

	return findings, nil
}

func analyzeDir(reg *parser.Registry, eng *analyzer.Analyzer, root string, stdout, stderr io.Writer) (int, error) {
	total := 0
	scanned := 0
	failed := 0

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			failed++
			fmt.Fprintf(stderr, "ошибка доступа (%s): %v\n", path, walkErr)
			return nil
		}
		if d.IsDir() {
			if path != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !reg.IsSupported(path) {
			return nil
		}
		scanned++
		findings, err := analyzeFile(reg, eng, path)
		if err != nil {
			failed++
			fmt.Fprintf(stderr, "ошибка анализа (%s): %v\n", path, err)
			return nil
		}
		total += len(findings)
		return report.PrintText(stdout, path, findings)
	})
	if err != nil {
		return 0, err
	}
	if failed > 0 {
		return total, fmt.Errorf("не удалось проанализировать файлов: %d", failed)
	}
	if scanned == 0 {
		fmt.Fprintf(stdout, "%s: поддерживаемые файлы конфигураций (.json, .yaml, .yml) не найдены.\n", root)
	}
	return total, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("размер конфигурации превышает лимит %d байт", limit)
	}
	return data, nil
}

func parseArgs(args []string) (cliOptions, error) {
	var opts cliOptions
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			opts.showHelp = true
			return opts, nil
		case arg == "-s" || arg == "--silent":
			opts.silent = true
		case arg == "--stdin":
			opts.useStdin = true
		case arg == "--serve":
			if i+1 >= len(args) {
				return opts, errors.New("флаг --serve требует адрес, например --serve :8080")
			}
			i++
			opts.serveAddr = args[i]
		case strings.HasPrefix(arg, "--serve="):
			opts.serveAddr = strings.TrimPrefix(arg, "--serve=")
			if opts.serveAddr == "" {
				return opts, errors.New("флаг --serve требует адрес, например --serve=:8080")
			}
		case arg == "--grpc":
			if i+1 >= len(args) {
				return opts, errors.New("флаг --grpc требует адрес, например --grpc :9090")
			}
			i++
			opts.grpcAddr = args[i]
		case strings.HasPrefix(arg, "--grpc="):
			opts.grpcAddr = strings.TrimPrefix(arg, "--grpc=")
			if opts.grpcAddr == "" {
				return opts, errors.New("флаг --grpc требует адрес, например --grpc=:9090")
			}
		default:
			if strings.HasPrefix(arg, "-") {
				return opts, fmt.Errorf("неизвестный флаг: %s", arg)
			}
			if opts.targetPath != "" {
				return opts, fmt.Errorf("лишний аргумент: %s", arg)
			}
			opts.targetPath = arg
		}
	}

	if opts.serveAddr != "" || opts.grpcAddr != "" {
		if opts.serveAddr != "" && opts.grpcAddr != "" {
			return opts, errors.New("укажите либо --serve, либо --grpc")
		}
		if opts.useStdin || opts.targetPath != "" {
			return opts, errors.New("серверный режим (--serve / --grpc) нельзя совмещать с путём к файлу или --stdin")
		}
		return opts, nil
	}

	if opts.useStdin && opts.targetPath != "" {
		return opts, errors.New("нельзя одновременно указывать путь к файлу и флаг --stdin")
	}
	if !opts.useStdin && opts.targetPath == "" {
		return opts, errors.New("укажите путь к файлу/директории, флаг --stdin, --serve или --grpc")
	}
	return opts, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Использование:")
	fmt.Fprintln(w, "  cfgcheck <путь_к_файлу_или_папке> [-s|--silent]")
	fmt.Fprintln(w, "  cfgcheck --stdin [-s|--silent]")
	fmt.Fprintln(w, "  cfgcheck --serve :8080")
	fmt.Fprintln(w, "  cfgcheck --grpc :9090")
	fmt.Fprintln(w, "\nФлаги:")
	fmt.Fprintln(w, "  -s, --silent         не завершаться с кодом ошибки при наличии проблем")
	fmt.Fprintln(w, "  --stdin              прочитать конфигурацию из стандартного потока ввода")
	fmt.Fprintln(w, "  --serve <addr>       запустить HTTP REST API сервер (например :8080)")
	fmt.Fprintln(w, "  --grpc <addr>        запустить gRPC-сервер (например :9090)")
	fmt.Fprintln(w, "  -h, --help           показать справку")
}
