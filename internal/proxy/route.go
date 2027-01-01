package proxy

import (
	"errors"
	"fmt"
	"maps"
	"net/http/httputil"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/roei10101/promptgate/internal/detect"
)

// Route sends the requests under a path prefix to an upstream of their own.
type Route struct {
	// Prefix is the path the route answers, e.g. "/gemini". It matches
	// whole path segments and is removed before the request is forwarded:
	// /gemini/v1beta/models reaches the upstream as /v1beta/models.
	Prefix string
	// Upstream is the base URL for this route.
	Upstream *url.URL
	// UpstreamKey is the provider credential for this route. Config's own
	// UpstreamKey is never used in its place: that key belongs to another
	// provider. When empty, the client's credentials are passed through.
	UpstreamKey string
	// UpstreamKeyHeader is the header for UpstreamKey, as in Config.
	UpstreamKeyHeader string
	// AllowedModels replaces Config.AllowedModels for this route, whose
	// upstream has models of its own. When empty, Config's list applies.
	AllowedModels []string
	// Mode replaces Config.Mode for this route. When empty, Config's applies.
	Mode Mode
	// DetectorModes adds to Config.DetectorModes for this route and wins
	// where both name a detector. A detector that only Config names keeps
	// that mode even if the route sets Mode, so that relaxing a route does
	// not relax the detectors that were singled out for every request.
	DetectorModes map[string]Mode
	// Detectors replaces Config.Detectors for this route, and
	// ToolResultDetectors Config.ToolResultDetectors. When nil, Config's
	// apply; an empty list runs none.
	Detectors           []detect.Detector
	ToolResultDetectors []detect.Detector
}

// routePrefix is what a prefix may look like: segments of characters that
// have only one spelling in a URL, so that comparing strings is enough.
var routePrefix = regexp.MustCompile(`^(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$`)

// checkRoutes validates routes and returns them with defaults filled in, the
// longest prefix first, which is the order they are tried in.
func checkRoutes(routes []Route) ([]Route, error) {
	sorted := make([]Route, 0, len(routes))
	seen := make(map[string]bool, len(routes))
	for _, rt := range routes {
		if !routePrefix.MatchString(rt.Prefix) {
			return nil, fmt.Errorf("invalid route %q: want a path such as /gemini, without a slash at the end", rt.Prefix)
		}
		if rt.Prefix == HealthPath || strings.HasPrefix(rt.Prefix, HealthPath+"/") {
			return nil, fmt.Errorf("invalid route %q: the gateway answers %s itself", rt.Prefix, HealthPath)
		}
		if seen[rt.Prefix] {
			return nil, fmt.Errorf("route %s is given twice", rt.Prefix)
		}
		seen[rt.Prefix] = true
		if err := checkUpstream(rt.Upstream); err != nil {
			return nil, fmt.Errorf("route %s: %w", rt.Prefix, err)
		}
		var err error
		if rt.UpstreamKeyHeader, err = checkCredential(rt.UpstreamKey, rt.UpstreamKeyHeader); err != nil {
			return nil, fmt.Errorf("route %s: %w", rt.Prefix, err)
		}
		sorted = append(sorted, rt)
	}
	sort.Slice(sorted, func(i, j int) bool { return len(sorted[i].Prefix) > len(sorted[j].Prefix) })
	return sorted, nil
}

// inheritDetectors fills in the detectors of the routes that have none of
// their own.
func inheritDetectors(routes []Route, detectors, toolResult []detect.Detector) {
	for i := range routes {
		rt := &routes[i]
		if rt.Detectors == nil {
			rt.Detectors = detectors
		}
		if rt.ToolResultDetectors == nil {
			rt.ToolResultDetectors = toolResult
		}
	}
}

// inheritModes fills in what the routes leave to the gateway's own modes, so
// that every route holds the modes in effect for it.
func inheritModes(routes []Route, mode Mode, detectorModes map[string]Mode) {
	for i := range routes {
		rt := &routes[i]
		if rt.Mode == "" {
			rt.Mode = mode
		}
		modes := make(map[string]Mode, len(detectorModes)+len(rt.DetectorModes))
		maps.Copy(modes, detectorModes)
		maps.Copy(modes, rt.DetectorModes)
		rt.DetectorModes = modes
	}
}

// modeFor returns the mode that applies to findings of one detector.
func (rt Route) modeFor(detector string) Mode {
	if m, ok := rt.DetectorModes[detector]; ok {
		return m
	}
	return rt.Mode
}

// checkUpstream reports whether u can be forwarded to.
func checkUpstream(u *url.URL) error {
	if u == nil || u.Host == "" {
		return errors.New("upstream URL with a host is required")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("upstream scheme must be http or https, got %q", u.Scheme)
	}
	return nil
}

// routeFor returns the route for a request URL: the longest matching prefix,
// or the default upstream when there is none.
//
// It compares the path as it was sent. A prefix written with percent-encoded
// letters is therefore not recognized, and there is no way for the decoded
// and the encoded form of a path to be routed differently.
func (g *gateway) routeFor(u *url.URL) Route {
	path := u.EscapedPath()
	for _, rt := range g.cfg.Routes {
		if rest, ok := strings.CutPrefix(path, rt.Prefix); ok && (rest == "" || rest[0] == '/') {
			if len(rt.AllowedModels) == 0 {
				rt.AllowedModels = g.cfg.AllowedModels
			}
			return rt
		}
	}
	return Route{
		Upstream:            g.cfg.Upstream,
		UpstreamKey:         g.cfg.UpstreamKey,
		UpstreamKeyHeader:   g.cfg.UpstreamKeyHeader,
		AllowedModels:       g.cfg.AllowedModels,
		Mode:                g.cfg.Mode,
		DetectorModes:       g.cfg.DetectorModes,
		Detectors:           g.cfg.Detectors,
		ToolResultDetectors: g.cfg.ToolResultDetectors,
	}
}

// apply points the outgoing request at the route's upstream.
func (rt Route) apply(pr *httputil.ProxyRequest) {
	// The prefix has no escaped characters, so both forms start with it.
	pr.Out.URL.Path = strings.TrimPrefix(pr.Out.URL.Path, rt.Prefix)
	pr.Out.URL.RawPath = strings.TrimPrefix(pr.Out.URL.RawPath, rt.Prefix)
	pr.SetURL(rt.Upstream)
	if rt.UpstreamKey != "" {
		setUpstreamKey(pr.Out.Header, rt.UpstreamKeyHeader, rt.UpstreamKey)
	}
}
