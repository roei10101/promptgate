package main

import (
	"io"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/detect"
	"github.com/roei10101/promptgate/internal/proxy"
)

func env(pairs map[string]string) func(string) string {
	return func(key string) string { return pairs[key] }
}

func TestParseOptionsDefaults(t *testing.T) {
	opts, err := parseOptions([]string{"-upstream", "https://api.example"}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.listen != "127.0.0.1:8080" {
		t.Errorf("listen = %q, want loopback by default", opts.listen)
	}
	if opts.mode != proxy.ModeBlock {
		t.Errorf("mode = %q, want block by default", opts.mode)
	}
	if opts.uninspectable != proxy.UninspectableReject {
		t.Errorf("uninspectable = %q, want reject (fail closed) by default", opts.uninspectable)
	}
	if opts.pii {
		t.Error("pii = true, want personal-data detection off by default")
	}
	if opts.maxBodyBytes != proxy.DefaultMaxBodyBytes {
		t.Errorf("maxBodyBytes = %d", opts.maxBodyBytes)
	}
	if opts.upstream.String() != "https://api.example" {
		t.Errorf("upstream = %s", opts.upstream)
	}
}

func TestParseOptionsEnvironmentAndFlagPrecedence(t *testing.T) {
	environment := env(map[string]string{
		"PROMPTGATE_UPSTREAM":       "http://localhost:11434",
		"PROMPTGATE_MODE":           "redact",
		"PROMPTGATE_LISTEN":         ":9000",
		"PROMPTGATE_MAX_BODY_BYTES": "2048",
		"PROMPTGATE_UNINSPECTABLE":  "forward",
		"PROMPTGATE_PII":            "true",
		"PROMPTGATE_DETECTOR_MODES": "private_key=block",
	})

	opts, err := parseOptions(nil, environment, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.upstream.Host != "localhost:11434" || opts.mode != proxy.ModeRedact ||
		opts.listen != ":9000" || opts.maxBodyBytes != 2048 || opts.uninspectable != proxy.UninspectableForward ||
		!opts.pii || opts.detectorModes["private_key"] != proxy.ModeBlock {
		t.Errorf("environment not applied: %+v", opts)
	}

	opts, err = parseOptions([]string{"-mode", "monitor"}, environment, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.mode != proxy.ModeMonitor {
		t.Errorf("mode = %q, want the flag to override the environment", opts.mode)
	}
}

func TestParseOptionsRejectsBadInput(t *testing.T) {
	cases := map[string][]string{
		"an upstream is required": {},
		"invalid upstream URL":    {"-upstream", "api.example"},
		"unknown mode":            {"-upstream", "https://api.example", "-mode", "shrug"},
		"unknown policy":          {"-upstream", "https://api.example", "-uninspectable", "ignore"},
		"invalid pii":             {"-upstream", "https://api.example", "-pii", "sometimes"},
		"invalid max-body-bytes":  {"-upstream", "https://api.example", "-max-body-bytes", "-1"},
		"unexpected argument":     {"-upstream", "https://api.example", "serve"},
		"want name=mode":          {"-upstream", "https://api.example", "-detector-modes", "jwt"},
	}
	for want, args := range cases {
		_, err := parseOptions(args, env(nil), io.Discard)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("args %v: error = %v, want one containing %q", args, err, want)
		}
	}
}

func TestVersionDoesNotNeedAnUpstream(t *testing.T) {
	var out strings.Builder
	if err := run(t.Context(), []string{"-version"}, env(nil), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "promptgate "+version) {
		t.Errorf("output = %q", out.String())
	}
}

func TestDetectorsIncludePIIOnlyWhenEnabled(t *testing.T) {
	has := func(ds []detect.Detector, name string) bool {
		for _, d := range ds {
			if d.Name() == name {
				return true
			}
		}
		return false
	}

	off := detectors(options{})
	on := detectors(options{pii: true})

	if !has(off, "aws_access_key_id") || !has(on, "aws_access_key_id") {
		t.Error("credential detectors must always be enabled")
	}
	if has(off, "email_address") {
		t.Error("personal-data detectors enabled without -pii")
	}
	for _, name := range []string{"card_number", "email_address", "phone_number"} {
		if !has(on, name) {
			t.Errorf("-pii does not enable %s", name)
		}
	}
}

func TestDetectorModeForADisabledDetectorFailsAtStartup(t *testing.T) {
	err := run(t.Context(), []string{"-upstream", "https://api.example", "-detector-modes", "email_address=redact"},
		env(nil), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "email_address") {
		t.Errorf("error = %v, want one naming the disabled detector", err)
	}
}
