package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseAllSettings(t *testing.T) {
	got, err := parse([]byte(`{
		"upstream": "https://api.example",
		"upstream_key_file": "/run/secrets/provider",
		"upstream_key_header": "x-api-key",
		"client_keys_file": "clients.txt",
		"listen": ":9000",
		"metrics_addr": "127.0.0.1:9090",
		"audit_file": "audit.jsonl",
		"mode": "redact",
		"detector_modes": {"private_key": "block", "email_address": "monitor"},
		"uninspectable": "forward",
		"pii": true,
		"injection": false,
		"allow_file": "allow.txt",
		"allowed_models": ["llama3.1:8b", "qwen2.5-*"],
		"canaries": ["pg-canary-1a2b3c4d"],
		"canary_mode": "monitor",
		"max_body_bytes": 2048,
		"rate_limit": 120,
		"rate_burst": 20,
		"daily_requests": 5000,
		"daily_tokens": 2000000
	}`), "/etc/promptgate")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"upstream":       "https://api.example",
		"listen":         ":9000",
		"metrics-addr":   "127.0.0.1:9090",
		"mode":           "redact",
		"detector-modes": "email_address=monitor,private_key=block",
		"uninspectable":  "forward",
		"pii":            "true",
		"injection":      "false",
		"audit-file":     filepath.Join("/etc/promptgate", "audit.jsonl"),
		"allow-file":     filepath.Join("/etc/promptgate", "allow.txt"),
		"allowed-models": "llama3.1:8b,qwen2.5-*",
		"canaries":       "pg-canary-1a2b3c4d",
		"canary-mode":    "monitor",
		"max-body-bytes": "2048",
		"rate-limit":     "120",
		"rate-burst":     "20",
		"daily-requests": "5000",
		"daily-tokens":   "2000000",

		"upstream-key-file":   "/run/secrets/provider",
		"upstream-key-header": "x-api-key",
		"client-keys-file":    filepath.Join("/etc/promptgate", "clients.txt"),
	}
	if !reflect.DeepEqual(got.Flags, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestParseLeavesOutAbsentKeys(t *testing.T) {
	got, err := parse([]byte(`{"upstream": "https://api.example"}`), ".")
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"upstream": "https://api.example"}; !reflect.DeepEqual(got.Flags, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseKeepsAnAbsoluteAllowFile(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "allow.txt")
	got, err := parse([]byte(`{"allow_file": "`+filepath.ToSlash(abs)+`"}`), "/elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.ToSlash(got.Flags["allow-file"]) != filepath.ToSlash(abs) {
		t.Errorf("allow-file = %q, want %q", got.Flags["allow-file"], abs)
	}
}

func TestParseResolvesTLSFilesNextToTheConfig(t *testing.T) {
	got, err := parse([]byte(`{"tls_cert_file": "tls.crt", "tls_key_file": "tls.key"}`), "conf")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"tls-cert-file": filepath.Join("conf", "tls.crt"),
		"tls-key-file":  filepath.Join("conf", "tls.key"),
	}
	if !reflect.DeepEqual(got.Flags, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseRoutes(t *testing.T) {
	got, err := parse([]byte(`{"routes": [
		{"path": "/gemini", "upstream": "https://a.example", "upstream_key_file": "a.txt", "upstream_key_header": "X-Api-Key"},
		{"path": "/mistral", "upstream": "https://m.example", "upstream_key_file": "/run/secrets/m"},
		{"path": "/local", "upstream": "http://localhost:11434", "allowed_models": ["llama3.1:8b", "qwen2.5-*"],
		 "mode": "monitor", "detector_modes": {"private_key": "block"}, "pii": false}
	]}`), "conf")
	if err != nil {
		t.Fatal(err)
	}
	monitor, off := "monitor", false
	want := []Route{
		{Path: "/gemini", Upstream: "https://a.example", UpstreamKeyFile: filepath.Join("conf", "a.txt"), UpstreamKeyHeader: "X-Api-Key"},
		{Path: "/mistral", Upstream: "https://m.example", UpstreamKeyFile: "/run/secrets/m"},
		{Path: "/local", Upstream: "http://localhost:11434", AllowedModels: []string{"llama3.1:8b", "qwen2.5-*"},
			Mode: &monitor, DetectorModes: map[string]string{"private_key": "block"}, PII: &off},
	}
	if !reflect.DeepEqual(got.Routes, want) {
		t.Errorf("got  %v\nwant %v", got.Routes, want)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"":                               "file is empty",
		`{`:                              "unexpected EOF",
		`{"detector_mode": {}}`:          `unknown field "detector_mode"`,
		`{"pii": "true"}`:                "cannot unmarshal string",
		`{"max_body_bytes": 1.5}`:        "cannot unmarshal number",
		`{} {}`:                          "unexpected data after",
		`{"allowed_models": []}`:         "allowed_models is empty",
		`{"allowed_models": [""]}`:       "allowed_models: entry 1 is empty",
		`{"allowed_models": ["a,b"]}`:    "allowed_models: entry 1 contains a comma",
		`{"canaries": ["ok", "a,b"]}`:    "canaries: entry 2 contains a comma",
		`{"detector_modes": {"a,b":""}}`: "detector_modes: entry 1 contains a comma",
		`{"routes": [{"prefix": "/a"}]}`: `unknown field "prefix"`,

		`{"routes": [{"path": "/a", "allowed_models": []}]}`:      `route "/a": allowed_models is empty`,
		`{"routes": [{"path": "/a", "allowed_models": ["a,b"]}]}`: `route "/a": allowed_models: entry 1 contains a comma`,
	}
	for doc, want := range cases {
		_, err := parse([]byte(doc), ".")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("parse(%s) error = %v, want one containing %q", doc, err, want)
		}
	}
}

func TestLoadNamesTheFileInErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "promptgate.json")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "read config") {
		t.Errorf("missing file: error = %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"nope": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("error = %v, want one naming %s", err, path)
	}
}
