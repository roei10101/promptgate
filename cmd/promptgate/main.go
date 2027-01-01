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
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/roei10101/promptgate/internal/audit"
	"github.com/roei10101/promptgate/internal/auth"
	"github.com/roei10101/promptgate/internal/budget"
	"github.com/roei10101/promptgate/internal/config"
	"github.com/roei10101/promptgate/internal/detect"
	"github.com/roei10101/promptgate/internal/metrics"
	"github.com/roei10101/promptgate/internal/proxy"
	"github.com/roei10101/promptgate/internal/ratelimit"
	"github.com/roei10101/promptgate/internal/tlscert"
)

func main() {
	os.Exit(realMain())
}

// realMain holds the body of main so that deferred calls run before the
// process exits: os.Exit skips them.
func realMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	var err error
	args := os.Args[1:]
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	switch command {
	case "new-key":
		err = newKey(args[1:], os.Stdout, os.Stderr)
	case "verify-audit":
		err = verifyAudit(args[1:], os.Stdout, os.Stderr)
	default:
		err = run(ctx, args, os.Getenv, os.Stderr, reload)
	}
	if err != nil {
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
	configFile    string
	listen        string
	tlsCertFile   string
	tlsKeyFile    string
	tlsCert       *tlscert.Source // nil for plain HTTP
	metricsAddr   string
	auditFile     string
	upstream      *url.URL
	routes        []proxy.Route
	routePII      map[string]bool // by prefix, for routes that set it
	routeInject   map[string]bool // likewise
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
	clientKeys    *auth.Keys
	rateLimiter   *ratelimit.Limiter
	budget        *budget.Budget
	upstreamKey   string
	keyHeader     string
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

// withDetectors returns the routes with a detector set for those that turn
// personal data or prompt injection on or off for themselves.
func withDetectors(opts options) []proxy.Route {
	routes := slices.Clone(opts.routes)
	for i := range routes {
		rt := &routes[i]
		own := opts
		if pii, ok := opts.routePII[rt.Prefix]; ok {
			own.pii = pii
			rt.Detectors = detectors(own)
		}
		if injection, ok := opts.routeInject[rt.Prefix]; ok {
			own.injection = injection
			// Not nil, which would mean the gateway's own set.
			rt.ToolResultDetectors = append([]detect.Detector{}, toolResultDetectors(own)...)
		}
	}
	return routes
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

// readClientKeys loads the keys clients authenticate with.
func readClientKeys(path string) (*auth.Keys, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path comes from the operator
	if err != nil {
		return nil, fmt.Errorf("read client-keys-file: %w", err)
	}
	defer f.Close()
	keys, err := auth.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("client-keys-file %s: %w", path, err)
	}
	return keys, nil
}

// readUpstreamKey loads the provider credential. It is only taken from a
// file: command lines and environments are visible in process listings and
// crash reports.
func readUpstreamKey(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path comes from the operator
	if err != nil {
		return "", fmt.Errorf("read upstream-key-file: %w", err)
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", fmt.Errorf("upstream-key-file %s is empty", path)
	}
	return key, nil
}

// parseUpstream checks the base URL of an LLM API.
func parseUpstream(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q: want http(s)://host[:port][/path]", s)
	}
	return u, nil
}

// parseRoutes reads the upstream, the key, the models and the modes of every
// route in the configuration file. The prefixes, and whether the detectors
// that are given a mode exist, are checked by proxy.New.
func parseRoutes(routes []config.Route) ([]proxy.Route, error) {
	parsed := make([]proxy.Route, 0, len(routes))
	for _, rt := range routes {
		u, err := parseUpstream(rt.Upstream)
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", rt.Path, err)
		}
		var key string
		if rt.UpstreamKeyFile != "" {
			if key, err = readUpstreamKey(rt.UpstreamKeyFile); err != nil {
				return nil, fmt.Errorf("route %q: %w", rt.Path, err)
			}
		} else if rt.UpstreamKeyHeader != "" {
			return nil, fmt.Errorf("route %q: upstream_key_header has no effect without upstream_key_file", rt.Path)
		}
		models, err := proxy.ParseAllowedModels(strings.Join(rt.AllowedModels, ","))
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", rt.Path, err)
		}
		var mode proxy.Mode
		if rt.Mode != nil {
			if mode, err = proxy.ParseMode(*rt.Mode); err != nil {
				return nil, fmt.Errorf("route %q: %w", rt.Path, err)
			}
		}
		detectorModes := make(map[string]proxy.Mode, len(rt.DetectorModes))
		for name, value := range rt.DetectorModes {
			if detectorModes[name], err = proxy.ParseMode(value); err != nil {
				return nil, fmt.Errorf("route %q: detector %q: %w", rt.Path, name, err)
			}
		}
		parsed = append(parsed, proxy.Route{
			Prefix: rt.Path, Upstream: u, UpstreamKey: key, UpstreamKeyHeader: rt.UpstreamKeyHeader,
			AllowedModels: models, Mode: mode, DetectorModes: detectorModes,
		})
	}
	return parsed, nil
}

// newRateLimiter builds the limiter for -rate-limit and -rate-burst, or
// returns nil when the limit is off. A burst of 0 means the same as the rate.
func newRateLimiter(rate, burst string) (*ratelimit.Limiter, error) {
	perMinute, err := strconv.Atoi(rate)
	if err != nil || perMinute < 0 {
		return nil, fmt.Errorf("invalid rate-limit %q: want requests per minute, or 0 for no limit", rate)
	}
	size, err := strconv.Atoi(burst)
	if err != nil || size < 0 {
		return nil, fmt.Errorf("invalid rate-burst %q: want a number of requests, or 0 for the rate limit", burst)
	}
	if perMinute == 0 {
		if size != 0 {
			return nil, errors.New("rate-burst has no effect without rate-limit")
		}
		return nil, nil
	}
	if size == 0 {
		size = perMinute
	}
	return ratelimit.New(perMinute, size)
}

// newBudget builds the budget for -daily-requests and -daily-tokens, or
// returns nil when both are off.
func newBudget(requests, tokens string) (*budget.Budget, error) {
	var (
		limits budget.Limits
		err    error
	)
	if limits.Requests, err = strconv.ParseInt(requests, 10, 64); err != nil {
		return nil, fmt.Errorf("invalid daily-requests %q: want a number of requests, or 0 for no limit", requests)
	}
	if limits.Tokens, err = strconv.ParseInt(tokens, 10, 64); err != nil {
		return nil, fmt.Errorf("invalid daily-tokens %q: want a number of tokens, or 0 for no limit", tokens)
	}
	if limits == (budget.Limits{}) {
		return nil, nil
	}
	return budget.New(limits)
}

// loadTLS reads the certificate for the listener, or returns nil when
// neither file is set.
func loadTLS(certFile, keyFile string) (*tlscert.Source, error) {
	if certFile == "" && keyFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("tls-cert-file and tls-key-file must be set together")
	}
	return tlscert.Load(certFile, keyFile)
}

// envKey returns the environment variable behind a flag, e.g.
// PROMPTGATE_MAX_BODY_BYTES for max-body-bytes.
func envKey(name string) string {
	return "PROMPTGATE_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
}

// fillUnset sets every flag that has no value yet and for which lookup
// returns one.
func fillUnset(fs *flag.FlagSet, lookup func(name string) (string, bool)) error {
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	var err error
	fs.VisitAll(func(f *flag.Flag) {
		if set[f.Name] || err != nil {
			return
		}
		if v, ok := lookup(f.Name); ok {
			err = fs.Set(f.Name, v)
		}
	})
	return err
}

// applyFallbacks fills the flags that were not given on the command line,
// first from the environment and then from the configuration file. An empty
// environment variable counts as unset. It returns the file's routes, which
// have no flag.
func applyFallbacks(fs *flag.FlagSet, getenv func(string) string) ([]config.Route, error) {
	err := fillUnset(fs, func(name string) (string, bool) {
		v := getenv(envKey(name))
		return v, v != ""
	})
	if err != nil {
		return nil, err
	}
	path := fs.Lookup("config").Value.String()
	if path == "" {
		return nil, nil
	}
	settings, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	return settings.Routes, fillUnset(fs, func(name string) (string, bool) {
		v, ok := settings.Flags[name]
		return v, ok
	})
}

// parseOptions reads flags, falling back to PROMPTGATE_* environment
// variables, then to the configuration file and then to the built-in
// defaults.
func parseOptions(args []string, getenv func(string) string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet("promptgate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFile := fs.String("config", "",
		"JSON configuration file; flags and environment variables override it (env PROMPTGATE_CONFIG)")
	listen := fs.String("listen", "127.0.0.1:8080",
		"address to listen on (env PROMPTGATE_LISTEN)")
	tlsCertFile := fs.String("tls-cert-file", "",
		"PEM file with the certificate chain to serve HTTPS with; needs -tls-key-file (default: plain HTTP) (env PROMPTGATE_TLS_CERT_FILE)")
	tlsKeyFile := fs.String("tls-key-file", "",
		"PEM file with the private key for -tls-cert-file (env PROMPTGATE_TLS_KEY_FILE)")
	metricsAddr := fs.String("metrics-addr", "",
		"address for a separate listener that serves Prometheus metrics at /metrics, e.g. 127.0.0.1:9090 (default: off) (env PROMPTGATE_METRICS_ADDR)")
	auditFile := fs.String("audit-file", "",
		"file to append a hash-chained record of every request to, see verify-audit (default: off) (env PROMPTGATE_AUDIT_FILE)")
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
	clientKeysFile := fs.String("client-keys-file", "",
		"file of client keys, one name:sha256 entry per line (see new-key); requests without one of these keys are rejected (default: no authentication) (env PROMPTGATE_CLIENT_KEYS_FILE)")
	rateLimit := fs.String("rate-limit", "0",
		"requests per minute each client may send, 0 for no limit; needs -client-keys-file (env PROMPTGATE_RATE_LIMIT)")
	rateBurst := fs.String("rate-burst", "0",
		"requests a client may send at once, 0 for the same number as -rate-limit (env PROMPTGATE_RATE_BURST)")
	dailyRequests := fs.String("daily-requests", "0",
		"requests each client may send per day (UTC), 0 for no limit; needs -client-keys-file (env PROMPTGATE_DAILY_REQUESTS)")
	dailyTokens := fs.String("daily-tokens", "0",
		"input and output tokens each client may use per day (UTC), 0 for no limit; needs -client-keys-file (env PROMPTGATE_DAILY_TOKENS)")
	upstreamKeyFile := fs.String("upstream-key-file", "",
		"file holding the provider API key, sent upstream in place of the client's credentials (default: pass the client's through) (env PROMPTGATE_UPSTREAM_KEY_FILE)")
	upstreamKeyHeader := fs.String("upstream-key-header", "Authorization",
		"header for the key from -upstream-key-file: Authorization (as a bearer token), X-Api-Key, X-Goog-Api-Key or Api-Key (env PROMPTGATE_UPSTREAM_KEY_HEADER)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *showVersion {
		return options{showVersion: true}, nil
	}
	routes, err := applyFallbacks(fs, getenv)
	if err != nil {
		return options{}, err
	}

	opts := options{
		configFile: *configFile, listen: *listen, metricsAddr: *metricsAddr,
		tlsCertFile: *tlsCertFile, tlsKeyFile: *tlsKeyFile, auditFile: *auditFile,
	}
	if *upstream == "" {
		return options{}, errors.New("an upstream is required: pass -upstream, set PROMPTGATE_UPSTREAM or put it in the config file")
	}
	if opts.upstream, err = parseUpstream(*upstream); err != nil {
		return options{}, err
	}
	if opts.routes, err = parseRoutes(routes); err != nil {
		return options{}, err
	}
	opts.routePII, opts.routeInject = make(map[string]bool), make(map[string]bool)
	for _, rt := range routes {
		if rt.PII != nil {
			opts.routePII[rt.Path] = *rt.PII
		}
		if rt.Injection != nil {
			opts.routeInject[rt.Path] = *rt.Injection
		}
	}

	if opts.tlsCert, err = loadTLS(*tlsCertFile, *tlsKeyFile); err != nil {
		return options{}, err
	}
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
	if *clientKeysFile != "" {
		if opts.clientKeys, err = readClientKeys(*clientKeysFile); err != nil {
			return options{}, err
		}
	}
	if opts.rateLimiter, err = newRateLimiter(*rateLimit, *rateBurst); err != nil {
		return options{}, err
	}
	if opts.budget, err = newBudget(*dailyRequests, *dailyTokens); err != nil {
		return options{}, err
	}
	if *upstreamKeyFile != "" {
		if opts.upstreamKey, err = readUpstreamKey(*upstreamKeyFile); err != nil {
			return options{}, err
		}
	}
	if opts.keyHeader, err = proxy.ParseUpstreamKeyHeader(*upstreamKeyHeader); err != nil {
		return options{}, err
	}
	opts.maxBodyBytes, err = strconv.ParseInt(*maxBody, 10, 64)
	if err != nil || opts.maxBodyBytes <= 0 {
		return options{}, fmt.Errorf("invalid max-body-bytes %q: want a positive integer", *maxBody)
	}
	return opts, nil
}

// newHandler builds the gateway handler for the options. gwMetrics and
// auditLog may be nil.
func newHandler(opts options, logger *slog.Logger, gwMetrics *proxy.Metrics, auditLog *audit.Log) (http.Handler, error) {
	return proxy.New(proxy.Config{
		Upstream:      opts.upstream,
		Routes:        withDetectors(opts),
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
		Audit:         auditLog,
		ClientKeys:    opts.clientKeys,
		RateLimiter:   opts.rateLimiter,
		Budget:        opts.budget,
		UpstreamKey:   opts.upstreamKey,

		UpstreamKeyHeader:   opts.keyHeader,
		ToolResultDetectors: toolResultDetectors(opts),
	})
}

// checkConfig validates the settings the gateway would start with, from the
// same flags, environment and file, without listening or contacting the
// upstream.
func checkConfig(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	opts, err := parseOptions(args, getenv, stderr)
	if err != nil {
		return err
	}
	if opts.showVersion {
		return errors.New("check-config does not take -version")
	}
	if _, err = newHandler(opts, slog.New(slog.DiscardHandler), nil, nil); err != nil {
		return err
	}
	if err = checkAddr(ctx, "listen", opts.listen); err != nil {
		return err
	}
	if opts.metricsAddr != "" {
		if err = checkAddr(ctx, "metrics-addr", opts.metricsAddr); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(stderr, "configuration is valid: %s, mode %s\n", opts.upstream.Redacted(), opts.mode)
	return err
}

// newKey creates a key for the client named in args. The entry for the
// client keys file goes to stdout, so that it can be appended to the file,
// and the key itself to stderr: this is the only time it is shown.
func newKey(args []string, stdout, stderr io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: promptgate new-key <client name>")
	}
	key := auth.NewKey()
	entry, err := auth.Entry(args[0], key)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintln(stdout, entry); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stderr, "key for %s (not stored, copy it now): %s\n", args[0], key)
	return err
}

// verifyAudit checks the audit log named in args. Without -head it can only
// tell that the records it finds belong together, not that none are missing
// from the end.
func verifyAudit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("promptgate verify-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	head := fs.String("head", "", "hash that must be in the log, from an earlier check or the gateway's own log")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "usage: promptgate verify-audit [-head hash] <file>")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: promptgate verify-audit [-head hash] <file>")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("read audit log: %w", err)
	}
	defer f.Close()
	records, last, err := audit.Verify(f, strings.ToLower(*head))
	if err != nil {
		return fmt.Errorf("audit log %s: %w (intact records: %d)", fs.Arg(0), err, records)
	}
	_, err = fmt.Fprintf(stdout, "%d records, chain intact, head %s\n", records, last)
	return err
}

// openCredential reports whether the options let anyone who can reach the
// listener use a provider credential, the default one or a route's.
func openCredential(opts options) bool {
	hasKey := opts.upstreamKey != "" ||
		slices.ContainsFunc(opts.routes, func(rt proxy.Route) bool { return rt.UpstreamKey != "" })
	if !hasKey || opts.clientKeys != nil {
		return false
	}
	host, _, err := net.SplitHostPort(opts.listen)
	if err != nil || host == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

// checkAddr reports whether addr has the host:port form a listener needs.
// The host is not resolved: the check may run on another machine.
func checkAddr(ctx context.Context, name, addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", name, err)
	}
	if _, err := net.DefaultResolver.LookupPort(ctx, "tcp", port); err != nil {
		return fmt.Errorf("invalid %s %q: %w", name, addr, err)
	}
	return nil
}

// warnOpenCredential logs a warning if openCredential applies to opts.
func warnOpenCredential(logger *slog.Logger, opts options) {
	if openCredential(opts) {
		logger.Warn("anyone who can reach this address can use an upstream key: set -client-keys-file", "listen", opts.listen)
	}
}

// logAttrs describes the settings in effect for the log. Values that are
// secrets, or would help to get around the policy, are only counted.
func logAttrs(opts options) []any {
	routes := make(map[string]string, len(opts.routes))
	routeModels := make(map[string][]string)
	routeModes := make(map[string]string)
	routeDetectorModes := make(map[string]map[string]proxy.Mode)
	for _, rt := range opts.routes {
		routes[rt.Prefix] = rt.Upstream.Redacted()
		if len(rt.AllowedModels) > 0 {
			routeModels[rt.Prefix] = rt.AllowedModels
		}
		if rt.Mode != "" {
			routeModes[rt.Prefix] = string(rt.Mode)
		}
		if len(rt.DetectorModes) > 0 {
			routeDetectorModes[rt.Prefix] = rt.DetectorModes
		}
	}
	return []any{
		"config", opts.configFile, "listen", opts.listen, "tls", opts.tlsCert != nil,
		"upstream", opts.upstream.Redacted(), "routes", routes, "mode", string(opts.mode),
		"detector_modes", opts.detectorModes, "route_modes", routeModes,
		"route_detector_modes", routeDetectorModes, "uninspectable", string(opts.uninspectable),
		"pii", opts.pii, "route_pii", opts.routePII,
		"injection", opts.injection, "route_injection", opts.routeInject, "allow_list_values", len(opts.allow),
		"allowed_models", opts.models, "route_allowed_models", routeModels, "canaries", len(opts.canaries), "canary_mode", string(opts.canaryMode),
		"metrics_addr", opts.metricsAddr, "audit_file", opts.auditFile, "client_keys", opts.clientKeys.Len(),
		"rate_limited", opts.rateLimiter != nil, "daily_budget", opts.budget != nil, "upstream_key", opts.upstreamKey != "",
	}
}

// run serves the gateway until ctx is done. Every value received from reload
// makes it read its configuration again.
func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer, reload <-chan os.Signal) error {
	if len(args) > 0 && args[0] == "check-config" {
		return checkConfig(ctx, args[1:], getenv, stderr)
	}
	opts, err := parseOptions(args, getenv, stderr)
	if err != nil {
		return err
	}
	if opts.showVersion {
		_, err = fmt.Fprintln(stderr, "promptgate", version)
		return err
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	var registry *metrics.Registry
	if opts.metricsAddr != "" {
		registry = metrics.NewRegistry()
	}
	gw, err := newGateway(opts, args, getenv, logger, registry)
	if err != nil {
		return err
	}

	defer gw.close()

	srv := &http.Server{
		Addr:              opts.listen,
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: streamed completions can legitimately run long.

		// The server's own errors, such as a failed TLS handshake, belong in
		// the JSON log too.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	if opts.tlsCert != nil {
		srv.TLSConfig = opts.tlsCert.Config(logger)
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
		go func() {
			if s.TLSConfig != nil {
				errc <- s.ListenAndServeTLS("", "")
				return
			}
			errc <- s.ListenAndServe()
		}()
	}
	logger.Info("promptgate listening", append([]any{"version", version}, logAttrs(opts)...)...)
	warnOpenCredential(logger, opts)

	runErr := serve(ctx, gw, reload, errc)
	if runErr == nil {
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

// serve applies reloads until ctx is done or a listener fails. If one
// listener fails, for example because its address is taken, the caller stops
// the other one too rather than run half-configured.
func serve(ctx context.Context, gw *gateway, reload <-chan os.Signal, errc <-chan error) error {
	for {
		select {
		case err := <-errc:
			return err
		case <-ctx.Done():
			return nil
		case <-reload:
			gw.reload()
		}
	}
}
