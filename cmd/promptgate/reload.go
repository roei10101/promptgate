package main

import (
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"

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
	handler, err := newHandler(opts, logger, g.metrics)
	if err != nil {
		return nil, err
	}
	g.current.Store(&handler)
	return g, nil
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
	// What the listeners use stays as it is, also for the next comparison.
	opts.listen, opts.metricsAddr = g.opts.listen, g.opts.metricsAddr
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
	handler, err := newHandler(opts, g.logger, g.metrics)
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
// belong to the listeners, which a reload does not touch.
func restartOnly(before, after options) []string {
	var names []string
	for _, s := range []struct{ name, before, after string }{
		{"listen", before.listen, after.listen},
		{"metrics-addr", before.metricsAddr, after.metricsAddr},
		{"tls-cert-file", before.tlsCertFile, after.tlsCertFile},
		{"tls-key-file", before.tlsKeyFile, after.tlsKeyFile},
	} {
		if s.before != s.after {
			names = append(names, s.name)
		}
	}
	return names
}
