// Package config reads the gateway's JSON configuration file.
//
// The file holds the same settings as the command-line flags, plus the
// routes, which are too structured for a flag. Load checks
// its structure (known keys, right types); what the values mean is checked
// where flags and environment variables are, so all three sources follow
// the same rules.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// file mirrors the JSON document. Pointers tell an absent key, which falls
// back to the default, from one set to a zero value.
type file struct {
	Upstream      *string           `json:"upstream"`
	UpstreamKey   *string           `json:"upstream_key_file"`
	UpstreamKeyIn *string           `json:"upstream_key_header"`
	ClientKeys    *string           `json:"client_keys_file"`
	Listen        *string           `json:"listen"`
	TLSCert       *string           `json:"tls_cert_file"`
	TLSKey        *string           `json:"tls_key_file"`
	MetricsAddr   *string           `json:"metrics_addr"`
	AuditFile     *string           `json:"audit_file"`
	Mode          *string           `json:"mode"`
	DetectorModes map[string]string `json:"detector_modes"`
	Uninspectable *string           `json:"uninspectable"`
	PII           *bool             `json:"pii"`
	Injection     *bool             `json:"injection"`
	AllowFile     *string           `json:"allow_file"`
	AllowedModels *[]string         `json:"allowed_models"`
	Canaries      *[]string         `json:"canaries"`
	CanaryMode    *string           `json:"canary_mode"`
	MaxBodyBytes  *int64            `json:"max_body_bytes"`
	RateLimit     *int64            `json:"rate_limit"`
	RateBurst     *int64            `json:"rate_burst"`
	DailyRequests *int64            `json:"daily_requests"`
	DailyTokens   *int64            `json:"daily_tokens"`
	Routes        []Route           `json:"routes"`
}

// Route is an entry of "routes": a path prefix with its own upstream.
type Route struct {
	Path              string            `json:"path"`
	Upstream          string            `json:"upstream"`
	UpstreamKeyFile   string            `json:"upstream_key_file"`
	UpstreamKeyHeader string            `json:"upstream_key_header"`
	AllowedModels     []string          `json:"allowed_models"`
	Mode              *string           `json:"mode"`
	DetectorModes     map[string]string `json:"detector_modes"`
	PII               *bool             `json:"pii"`
	Injection         *bool             `json:"injection"`
}

// Settings is what a configuration file sets.
type Settings struct {
	// Flags holds the settings that are also flags, keyed by flag name and
	// written the way the flag expects them.
	Flags map[string]string
	// Routes can only be set in the file: each one has several settings of
	// its own, which would not be readable on a command line.
	Routes []Route
}

// Load reads the file at path. Unknown keys are an error: a misspelled
// "detector_modes" must not silently leave a policy off.
func Load(path string) (Settings, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path comes from the operator
	if err != nil {
		return Settings{}, fmt.Errorf("read config: %w", err)
	}
	settings, err := parse(data, filepath.Dir(path))
	if err != nil {
		return Settings{}, fmt.Errorf("config %s: %w", path, err)
	}
	return settings, nil
}

// parse decodes a configuration document. Relative file names in it are
// resolved against dir, the directory of the config file, so that the files
// can be moved or mounted together.
func parse(data []byte, dir string) (Settings, error) {
	var f file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return Settings{}, errors.New("file is empty")
		}
		return Settings{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Settings{}, errors.New("unexpected data after the configuration object")
	}

	flags, err := flagValues(f, dir)
	if err != nil {
		return Settings{}, err
	}
	for i := range f.Routes {
		rt := &f.Routes[i]
		if rt.UpstreamKeyFile != "" {
			rt.UpstreamKeyFile = resolve(dir, rt.UpstreamKeyFile)
		}
		if rt.AllowedModels != nil {
			if _, err := modelList(rt.AllowedModels); err != nil {
				return Settings{}, fmt.Errorf("route %q: %w", rt.Path, err)
			}
		}
	}
	return Settings{Flags: flags, Routes: f.Routes}, nil
}

// resolve returns name as seen from dir, unless it is absolute.
func resolve(dir, name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(dir, name)
}

// flagValues returns the settings in f that are also flags, keyed by flag
// name.
func flagValues(f file, dir string) (map[string]string, error) {
	values := make(map[string]string)
	for name, s := range map[string]*string{
		"upstream":      f.Upstream,
		"listen":        f.Listen,
		"metrics-addr":  f.MetricsAddr,
		"mode":          f.Mode,
		"uninspectable": f.Uninspectable,
		"canary-mode":   f.CanaryMode,

		"upstream-key-header": f.UpstreamKeyIn,
	} {
		if s != nil {
			values[name] = *s
		}
	}
	for name, b := range map[string]*bool{"pii": f.PII, "injection": f.Injection} {
		if b != nil {
			values[name] = strconv.FormatBool(*b)
		}
	}
	for name, n := range map[string]*int64{
		"max-body-bytes": f.MaxBodyBytes,
		"rate-limit":     f.RateLimit,
		"rate-burst":     f.RateBurst,
		"daily-requests": f.DailyRequests,
		"daily-tokens":   f.DailyTokens,
	} {
		if n != nil {
			values[name] = strconv.FormatInt(*n, 10)
		}
	}
	for name, path := range map[string]*string{
		"allow-file":        f.AllowFile,
		"audit-file":        f.AuditFile,
		"client-keys-file":  f.ClientKeys,
		"upstream-key-file": f.UpstreamKey,
		"tls-cert-file":     f.TLSCert,
		"tls-key-file":      f.TLSKey,
	} {
		if path == nil || *path == "" {
			continue
		}
		values[name] = resolve(dir, *path)
	}

	if f.AllowedModels != nil {
		list, err := modelList(*f.AllowedModels)
		if err != nil {
			return nil, err
		}
		values["allowed-models"] = list
	}
	if f.Canaries != nil {
		list, err := joinList("canaries", *f.Canaries)
		if err != nil {
			return nil, err
		}
		values["canaries"] = list
	}
	if len(f.DetectorModes) > 0 {
		pairs := make([]string, 0, len(f.DetectorModes))
		for name, mode := range f.DetectorModes {
			pairs = append(pairs, name+"="+mode)
		}
		sort.Strings(pairs)
		list, err := joinList("detector_modes", pairs)
		if err != nil {
			return nil, err
		}
		values["detector-modes"] = list
	}
	return values, nil
}

// modelList writes "allowed_models" as a flag value. An empty list reads as
// "no model is allowed", but an empty flag means "any model", and an empty
// list in a route the default one. Refuse it rather than pick one.
func modelList(models []string) (string, error) {
	if len(models) == 0 {
		return "", errors.New("allowed_models is empty: leave it out if there is nothing to restrict")
	}
	return joinList("allowed_models", models)
}

// joinList writes items as a comma-separated flag value. An item with a
// comma in it would come back as two, and a single empty item as an empty
// list, so both are refused.
func joinList(key string, items []string) (string, error) {
	for i, item := range items {
		if strings.TrimSpace(item) == "" {
			return "", fmt.Errorf("%s: entry %d is empty", key, i+1)
		}
		if strings.Contains(item, ",") {
			return "", fmt.Errorf("%s: entry %d contains a comma", key, i+1)
		}
	}
	return strings.Join(items, ","), nil
}
