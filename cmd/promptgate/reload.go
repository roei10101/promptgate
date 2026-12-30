package main

import (
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/roei10101/promptgate/internal/audit"
	"github.com/roei10101/promptgate/internal/metrics"
	"github.com/roei10101/promptgate/internal/proxy"
)

// gateway is the handler behind the listener. Its configuration can be
// replaced while it serves: requests that are already running, long streamed
// completions included, finish under the configuration they started with.
type gateway struct {
	args   []string
	getenv func(string) string
	logger *slog.Logger

	metrics *proxy.Metrics      // nil without a metrics listener
	reloads *metrics.CounterVec // nil without a metrics listener
	audit   *audit.Log          // nil without an audit file

	opts    options // only touched by newGateway and reload
	current atomic.Pointer[http.Handler]
}

// newGateway builds the gateway for opts, which were parsed from args and
// getenv; reload reads the same two again. registry may be nil.
func newGateway(opts options, args []string, getenv func(string) string, logger *slog.Logger, registry *metrics.Registry) (*gateway, error) {
	g := &gateway{args: args, getenv: getenv, logger: logger, opts: opts}
	if registry != nil {
		g.metrics = proxy.NewMetrics(registry)
		g.reloads = registry.NewCounterVec("promptgate_config_reloads_total",
			"Configuration reloads by result.", "result")
		g.reloads.Add(0, "success")
		g.reloads.Add(0, "error")
	}
	if opts.auditFile != "" {
		var err error
		if g.audit, err = openAudit(opts.auditFile, logger); err != nil {
			return nil, err
		}
	}
	handler, err := newHandler(opts, logger, g.metrics, g.audit)
	if err != nil {
		g.close()
		return nil, err
	}
	g.current.Store(&handler)
	return g, nil
}

// openAudit opens the audit log and notes where its chain stands in the
// ordinary log. That copy of the hash is what a later check of the file can be
// held against.
func openAudit(path string, logger *slog.Logger) (*audit.Log, error) {
	l, dropped, err := audit.Open(path)
	if err != nil {
		return nil, err
	}
	if dropped > 0 {
		logger.Warn("removed an unfinished record from the end of the audit log", "file", path, "bytes", dropped)
	}
	records, head := l.Head()
	logger.Info("audit log opened", "file", path, "records", records, "head", head)
	return l, nil
}

// close releases what the gateway holds, once no request is running.
func (g *gateway) close() {
	if g.audit == nil {
		return
	}
	records, head := g.audit.Head()
	if err := g.audit.Close(); err != nil {
		g.logger.Error("cannot close the audit log", "file", g.opts.auditFile, "error", err.Error())
		return
	}
	g.logger.Info("audit log closed", "file", g.opts.auditFile, "records", records, "head", head)
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*g.current.Load()).ServeHTTP(w, r)
}

// reload reads the configuration file and the files it names again and
// switches to the result. If anything in it is invalid the gateway keeps
// running as it was: a typo must neither stop traffic nor turn a policy off.
// It must not be called concurrently.
func (g *gateway) reload() {
	opts, handler, err := g.load()
	if err != nil {
		g.logger.Error("cannot reload the configuration, keeping the previous one", "error", err.Error())
		g.countReload("error")
		return
	}
	for _, name := range restartOnly(g.opts, opts) {
		g.logger.Warn("this setting changed but only applies after a restart", "setting", name)
	}
	// What the listeners and the audit log use stays as it is, also for the next comparison.
	opts.listen, opts.metricsAddr = g.opts.listen, g.opts.metricsAddr
	opts.auditFile = g.opts.auditFile
	opts.tlsCert, opts.tlsCertFile, opts.tlsKeyFile = g.opts.tlsCert, g.opts.tlsCertFile, g.opts.tlsKeyFile

	g.opts = opts
	g.current.Store(&handler)
	g.countReload("success")
	g.logger.Info("configuration reloaded", logAttrs(opts)...)
	warnOpenCredential(g.logger, opts)
}

// load parses the configuration as it is now and builds a handler for it.
func (g *gateway) load() (options, http.Handler, error) {
	opts, err := parseOptions(g.args, g.getenv, io.Discard)
	if err != nil {
		return options{}, nil, err
	}
	if opts.rateLimiter.SameLimits(g.opts.rateLimiter) {
		// A new limiter would hand every client a full burst.
		opts.rateLimiter = g.opts.rateLimiter
	}
	opts.budget.ContinueFrom(g.opts.budget)
	handler, err := newHandler(opts, g.logger, g.metrics, g.audit)
	if err != nil {
		return options{}, nil, err
	}
	return opts, handler, nil
}

func (g *gateway) countReload(result string) {
	if g.reloads != nil {
		g.reloads.Inc(result)
	}
}

// restartOnly names the settings that differ between two configurations but
// belong to the listeners or the audit log, which a reload does not touch.
func restartOnly(before, after options) []string {
	var names []string
	for _, s := range []struct{ name, before, after string }{
		{"listen", before.listen, after.listen},
		{"metrics-addr", before.metricsAddr, after.metricsAddr},
		{"audit-file", before.auditFile, after.auditFile},
		{"tls-cert-file", before.tlsCertFile, after.tlsCertFile},
		{"tls-key-file", before.tlsKeyFile, after.tlsKeyFile},
	} {
		if s.before != s.after {
			names = append(names, s.name)
		}
	}
	return names
}
