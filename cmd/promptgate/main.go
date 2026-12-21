// Command promptgate runs the gateway: a reverse proxy that sits between
// applications and an LLM API and stops credentials from leaving in prompts.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/roei10101/promptgate/internal/detect"
	"github.com/roei10101/promptgate/internal/metrics"
	"github.com/roei10101/promptgate/internal/proxy"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(realMain())
}

// realMain holds the body of main so that deferred calls run before the
// process exits: os.Exit skips them.
func realMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, "promptgate:", err)
		return 1
	}
	return 0
}

// options is the validated command-line configuration.
type options struct {
	listen        string
	metricsAddr   string
	upstream      *url.URL
	mode          proxy.Mode
	detectorModes map[string]proxy.Mode
	uninspectable proxy.Uninspectable
	pii           bool
	injection     bool
	allow         []string
	models        []string
	canaries      []string
	canaryMode    proxy.CanaryMode
	maxBodyBytes  int64
	showVersion   bool
}

// detectors returns the detector set for the options: the credential
// detectors always, plus the personal-data detectors when -pii is set, all
// of them ignoring the values from -allow-file.
func detectors(opts options) []detect.Detector {
	ds := detect.Secrets()
	if opts.pii {
		ds = append(ds, detect.PII()...)
	}
	return detect.AllowList(ds, opts.allow)
}

// toolResultDetectors returns the detectors that only run on tool results
// and documents: the prompt-injection heuristics when -injection is set.
func toolResultDetectors(opts options) []detect.Detector {
	if !opts.injection {
		return nil
	}
	return detect.Injection()
}

// readAllowList reads known-safe values from path, one per line. Surrounding
// whitespace is trimmed, and blank lines and lines starting with # are
// skipped so the file can be commented.
func readAllowList(path string) ([]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path comes from the operator
	if err != nil {
		return nil, fmt.Errorf("read allow-file: %w", err)
	}
	var values []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		values = append(values, line)
	}
	return values, nil
}

// envKey returns the environment variable behind a flag, e.g.
// PROMPTGATE_MAX_BODY_BYTES for max-body-bytes.
func envKey(name string) string {
	return "PROMPTGATE_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
}

// applyFallbacks fills every flag that was not given on the command line
// from its environment variable. An empty variable counts as unset.
func applyFallbacks(fs *flag.FlagSet, getenv func(string) string) error {
	given := map[string]bool{"version": true} // has no environment variable
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })

	var err error
	fs.VisitAll(func(f *flag.Flag) {
		if given[f.Name] || err != nil {
			return
		}
		if v := getenv(envKey(f.Name)); v != "" {
			err = fs.Set(f.Name, v)
		}
	})
	return err
}

// parseOptions reads flags, falling back to PROMPTGATE_* environment
// variables and then to the built-in defaults.
func parseOptions(args []string, getenv func(string) string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet("promptgate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8080",
		"address to listen on (env PROMPTGATE_LISTEN)")
	metricsAddr := fs.String("metrics-addr", "",
		"address for a separate listener that serves Prometheus metrics at /metrics, e.g. 127.0.0.1:9090 (default: off) (env PROMPTGATE_METRICS_ADDR)")
	upstream := fs.String("upstream", "",
		"base URL of the LLM API to forward to, required (env PROMPTGATE_UPSTREAM)")
	mode := fs.String("mode", string(proxy.ModeBlock),
		"what to do with a request that contains a secret: block, redact or monitor (env PROMPTGATE_MODE)")
	detectorModes := fs.String("detector-modes", "",
		"per-detector modes that override -mode, e.g. private_key=block,email_address=redact (env PROMPTGATE_DETECTOR_MODES)")
	uninspectable := fs.String("uninspectable", string(proxy.UninspectableReject),
		"what to do with a JSON body that cannot be inspected (malformed, or compressed other than gzip): reject or forward (env PROMPTGATE_UNINSPECTABLE)")
	maxBody := fs.String("max-body-bytes", strconv.Itoa(proxy.DefaultMaxBodyBytes),
		"largest request body to accept, in bytes (env PROMPTGATE_MAX_BODY_BYTES)")
	pii := fs.String("pii", "false",
		"also detect personal data (card numbers, e-mail addresses, international phone numbers): true or false (env PROMPTGATE_PII)")
	injection := fs.String("injection", "false",
		"also look for prompt injection (instruction overrides, chat role tags, concealment, hidden Unicode) in tool results and documents: true or false (env PROMPTGATE_INJECTION)")
	allowFile := fs.String("allow-file", "",
		"file of known-safe values (test keys, documentation examples), one per line, that are never reported (env PROMPTGATE_ALLOW_FILE)")
	allowedModels := fs.String("allowed-models", "",
		"comma-separated models clients may request; an entry ending in * is a prefix (default: any model) (env PROMPTGATE_ALLOWED_MODELS)")
	canaries := fs.String("canaries", "",
		"comma-separated system-prompt canaries to look for in responses, streamed ones included (default: responses are not scanned) (env PROMPTGATE_CANARIES)")
	canaryMode := fs.String("canary-mode", string(proxy.CanaryBlock),
		"what to do with a response that contains a canary: block or monitor (env PROMPTGATE_CANARY_MODE)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if err := applyFallbacks(fs, getenv); err != nil {
		return options{}, err
	}

	opts := options{listen: *listen, metricsAddr: *metricsAddr, showVersion: *showVersion}
	if opts.showVersion {
		return opts, nil
	}

	if *upstream == "" {
		return options{}, errors.New("an upstream is required: pass -upstream or set PROMPTGATE_UPSTREAM")
	}
	u, err := url.Parse(*upstream)
	if err != nil {
		return options{}, fmt.Errorf("invalid upstream URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return options{}, fmt.Errorf("invalid upstream URL %q: want http(s)://host[:port][/path]", *upstream)
	}
	opts.upstream = u

	if opts.mode, err = proxy.ParseMode(*mode); err != nil {
		return options{}, err
	}
	if opts.detectorModes, err = proxy.ParseDetectorModes(*detectorModes); err != nil {
		return options{}, err
	}
	if opts.uninspectable, err = proxy.ParseUninspectable(*uninspectable); err != nil {
		return options{}, err
	}
	if opts.pii, err = strconv.ParseBool(*pii); err != nil {
		return options{}, fmt.Errorf("invalid pii %q: want true or false", *pii)
	}
	if opts.injection, err = strconv.ParseBool(*injection); err != nil {
		return options{}, fmt.Errorf("invalid injection %q: want true or false", *injection)
	}
	if *allowFile != "" {
		if opts.allow, err = readAllowList(*allowFile); err != nil {
			return options{}, err
		}
	}
	if opts.models, err = proxy.ParseAllowedModels(*allowedModels); err != nil {
		return options{}, err
	}
	if opts.canaries, err = proxy.ParseCanaries(*canaries); err != nil {
		return options{}, err
	}
	if opts.canaryMode, err = proxy.ParseCanaryMode(*canaryMode); err != nil {
		return options{}, err
	}
	opts.maxBodyBytes, err = strconv.ParseInt(*maxBody, 10, 64)
	if err != nil || opts.maxBodyBytes <= 0 {
		return options{}, fmt.Errorf("invalid max-body-bytes %q: want a positive integer", *maxBody)
	}
	return opts, nil
}

func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	opts, err := parseOptions(args, getenv, stderr)
	if err != nil {
		return err
	}
	if opts.showVersion {
		_, err = fmt.Fprintln(stderr, "promptgate", version)
		return err
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	var (
		registry  *metrics.Registry
		gwMetrics *proxy.Metrics
	)
	if opts.metricsAddr != "" {
		registry = metrics.NewRegistry()
		gwMetrics = proxy.NewMetrics(registry)
	}
	handler, err := proxy.New(proxy.Config{
		Upstream:      opts.upstream,
		Mode:          opts.mode,
		DetectorModes: opts.detectorModes,
		Uninspectable: opts.uninspectable,
		Detectors:     detectors(opts),
		AllowedModels: opts.models,
		Canaries:      opts.canaries,
		CanaryMode:    opts.canaryMode,
		MaxBodyBytes:  opts.maxBodyBytes,
		Logger:        logger,
		Metrics:       gwMetrics,

		ToolResultDetectors: toolResultDetectors(opts),
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              opts.listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: streamed completions can legitimately run long.
	}

	servers := []*http.Server{srv}
	if registry != nil {
		mux := http.NewServeMux()
		mux.Handle("/metrics", proxy.Handler(registry))
		servers = append(servers, &http.Server{
			Addr:              opts.metricsAddr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			WriteTimeout:      30 * time.Second,
		})
	}

	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func() { errc <- s.ListenAndServe() }()
	}
	logger.Info("promptgate listening", "version", version, "listen", opts.listen,
		"upstream", opts.upstream.Redacted(), "mode", string(opts.mode), "detector_modes", opts.detectorModes, "uninspectable", string(opts.uninspectable), "pii", opts.pii, "injection", opts.injection, "allow_list_values", len(opts.allow), "allowed_models", opts.models, "canaries", len(opts.canaries), "canary_mode", string(opts.canaryMode), "metrics_addr", opts.metricsAddr)

	var runErr error
	select {
	case runErr = <-errc:
		// One listener failed (e.g. its address is taken): stop the other
		// one too rather than run half-configured.
	case <-ctx.Done():
		logger.Info("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(shutdownCtx); err != nil && runErr == nil {
			runErr = fmt.Errorf("graceful shutdown: %w", err)
		}
	}
	return runErr
}
