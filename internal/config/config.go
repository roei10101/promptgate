// Package config reads the gateway's JSON configuration file.
//
// The file holds the same settings as the command-line flags. Load checks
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
}

// Load reads the file at path and returns its settings keyed by flag name,
// written the way the flag expects them. Unknown keys are an error: a
// misspelled "detector_modes" must not silently leave a policy off.
func Load(path string) (map[string]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path comes from the operator
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	values, err := parse(data, filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return values, nil
}

// parse decodes a configuration document. Relative file names in it are
// resolved against dir, the directory of the config file, so that the files
// can be moved or mounted together.
func parse(data []byte, dir string) (map[string]string, error) {
	var f file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the configuration object")
	}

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
		values[name] = *path
		if !filepath.IsAbs(*path) {
			values[name] = filepath.Join(dir, *path)
		}
	}

	if f.AllowedModels != nil {
		// An empty list reads as "no model is allowed", but an empty flag
		// means "any model". Refuse it rather than pick one.
		if len(*f.AllowedModels) == 0 {
			return nil, errors.New("allowed_models is empty: leave it out to allow any model")
		}
		list, err := joinList("allowed_models", *f.AllowedModels)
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
