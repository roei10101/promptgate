package main

import (
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func verify(args ...string) (string, error) {
	var out strings.Builder
	err := verifyAudit(args, &out, io.Discard)
	return out.String(), err
}

func TestAuditFileSurvivesReloadAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	settings := `, "audit_file": "` + filepath.ToSlash(path) + `"`
	tg := newTestGateway(t, settings, nil)
	if got := tg.send(""); got != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", got)
	}
	tg.reloadWith(settings + `, "mode": "monitor"`)
	if got := tg.send(""); got != http.StatusOK {
		t.Fatalf("status = %d after the reload, want 200", got)
	}
	// Turning the audit log off takes a restart.
	tg.reloadWith(`, "mode": "monitor"`)
	if !strings.Contains(tg.log.String(), `"setting":"audit-file"`) {
		t.Errorf("no warning about the audit file: %s", tg.log)
	}
	tg.send("")
	tg.close()

	// The hash in the ordinary log is there to be checked against.
	m := regexp.MustCompile(`"msg":"audit log closed".*"records":3,"head":"([0-9a-f]{64})"`).FindStringSubmatch(tg.log.String())
	if m == nil {
		t.Fatalf("the end of the chain was not logged: %s", tg.log)
	}

	opts, err := parseOptions([]string{"-upstream", "https://api.example", "-audit-file", path}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := newGateway(opts, nil, env(nil), slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	restarted.close()

	out, err := verify("-head", m[1], path)
	if err != nil || out != "3 records, chain intact, head "+m[1]+"\n" {
		t.Errorf("verify-audit = %q, %v", out, err)
	}
}

func TestVerifyAuditReportsProblems(t *testing.T) {
	empty := writeFile(t, "empty.jsonl", "")
	for want, args := range map[string][]string{
		"usage:":                    {},
		"read audit log":            {filepath.Join(t.TempDir(), "gone.jsonl")},
		"line 1: not an audit":      {writeFile(t, "notes.txt", "hello\n")},
		"expected hash is not in":   {"-head", strings.Repeat("a", 64), empty},
		"flag provided but not def": {"-hash", "a", empty},
	} {
		if _, err := verify(args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("verify-audit %q: error = %v, want one containing %q", args, err, want)
		}
	}
	if out, err := verify(empty); err != nil || !strings.HasPrefix(out, "0 records") {
		t.Errorf("empty log: %q, %v", out, err)
	}
}

func TestGatewayDoesNotStartWithoutItsAuditFile(t *testing.T) {
	err := run(t.Context(), []string{"-upstream", "https://api.example", "-listen", "127.0.0.1:0",
		"-audit-file", filepath.Join(t.TempDir(), "missing", "audit.jsonl")}, env(nil), io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "open audit log") {
		t.Errorf("error = %v", err)
	}
}
