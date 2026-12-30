package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/roei10101/promptgate/internal/auth"
	"github.com/roei10101/promptgate/internal/metrics"
)

// testGateway is a gateway in front of a fake upstream, configured by a file
// that the test rewrites.
type testGateway struct {
	*gateway
	t        *testing.T
	path     string
	upstream string
	log      *strings.Builder
}

// newTestGateway starts from settings, the JSON members that follow
// "upstream" in the configuration file.
func newTestGateway(t *testing.T, settings string, registry *metrics.Registry) *testGateway {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(upstream.Close)
	tg := &testGateway{t: t, upstream: upstream.URL, log: &strings.Builder{}}
	tg.path = writeConfig(t, tg.document(settings))

	args := []string{"-config", tg.path}
	opts, err := parseOptions(args, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	tg.gateway, err = newGateway(opts, args, env(nil), slog.New(slog.NewJSONHandler(tg.log, nil)), registry)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func (tg *testGateway) document(settings string) string {
	return `{"upstream": "` + tg.upstream + `"` + settings + `}`
}

// reloadWith replaces the configuration file and reloads it.
func (tg *testGateway) reloadWith(settings string) {
	tg.t.Helper()
	if err := os.WriteFile(tg.path, []byte(tg.document(settings)), 0o600); err != nil {
		tg.t.Fatal(err)
	}
	tg.reload()
}

// send posts a prompt that holds an example AWS key and returns the status.
func (tg *testGateway) send(clientKey string) int {
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model": "m", "prompt": "AKIAIOSFODNN7EXAMPLE"}`))
	r.Header.Set("Content-Type", "application/json")
	if clientKey != "" {
		r.Header.Set("Authorization", "Bearer "+clientKey)
	}
	rec := httptest.NewRecorder()
	tg.ServeHTTP(rec, r)
	return rec.Code
}

func TestReloadAppliesTheNewPolicy(t *testing.T) {
	tg := newTestGateway(t, "", nil)
	if got := tg.send(""); got != http.StatusForbidden {
		t.Fatalf("status = %d before the reload, want 403", got)
	}
	tg.reloadWith(`, "mode": "monitor"`)
	if got := tg.send(""); got != http.StatusOK {
		t.Errorf("status = %d after switching to monitor, want 200", got)
	}
	if !strings.Contains(tg.log.String(), `"msg":"configuration reloaded"`) {
		t.Errorf("reload not logged: %s", tg.log)
	}
}

func TestFailedReloadKeepsTheConfiguration(t *testing.T) {
	registry := metrics.NewRegistry()
	tg := newTestGateway(t, `, "mode": "monitor"`, registry)

	for name, settings := range map[string]string{
		"syntax error":      `, "mode": `,
		"unknown key":       `, "mdoe": "block"`,
		"rejected by proxy": `, "detector_modes": {"no_such_detector": "block"}`,
		"missing file":      `, "allow_file": "gone.txt"`,
	} {
		tg.log.Reset()
		tg.reloadWith(settings)
		if got := tg.send(""); got != http.StatusOK {
			t.Errorf("%s: status = %d, want the old policy to stay", name, got)
		}
		if !strings.Contains(tg.log.String(), "keeping the previous one") {
			t.Errorf("%s: failure not logged: %s", name, tg.log)
		}
	}

	tg.reloadWith(`, "mode": "block"`)
	if got := tg.send(""); got != http.StatusForbidden {
		t.Errorf("status = %d after a valid reload, want 403", got)
	}
	if failed, ok := tg.reloads.Value("error"), tg.reloads.Value("success"); failed != 4 || ok != 1 {
		t.Errorf("counted %v failed and %v successful reloads, want 4 and 1", failed, ok)
	}
}

func TestReloadReadsReferencedFilesAgain(t *testing.T) {
	oldKey, newKey := auth.NewKey(), auth.NewKey()
	entry := func(key string) string {
		e, err := auth.Entry("app", key)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	keys := writeFile(t, "keys.txt", entry(oldKey))
	tg := newTestGateway(t, `, "mode": "monitor", "client_keys_file": "`+keys+`"`, nil)

	if err := os.WriteFile(keys, []byte(entry(newKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := tg.send(oldKey); got != http.StatusOK {
		t.Errorf("old key before the reload: status = %d, want 200", got)
	}
	tg.reload()
	if got := tg.send(oldKey); got != http.StatusUnauthorized {
		t.Errorf("revoked key after the reload: status = %d, want 401", got)
	}
	if got := tg.send(newKey); got != http.StatusOK {
		t.Errorf("new key after the reload: status = %d, want 200", got)
	}
}

func TestReloadKeepsRateLimitUsage(t *testing.T) {
	key := auth.NewKey()
	entry, err := auth.Entry("app", key)
	if err != nil {
		t.Fatal(err)
	}
	base := `, "mode": "monitor", "client_keys_file": "` + writeFile(t, "keys.txt", entry) + `"`
	tg := newTestGateway(t, base+`, "rate_limit": 1`, nil)
	if got := tg.send(key); got != http.StatusOK {
		t.Fatalf("first request: status = %d, want 200", got)
	}

	tg.reloadWith(base + `, "rate_limit": 1, "pii": true`)
	if got := tg.send(key); got != http.StatusTooManyRequests {
		t.Errorf("same limit after a reload: status = %d, want 429", got)
	}
	tg.reloadWith(base + `, "rate_limit": 2`)
	if got := tg.send(key); got != http.StatusOK {
		t.Errorf("raised limit after a reload: status = %d, want 200", got)
	}
}

func TestReloadKeepsBudgetUsage(t *testing.T) {
	key := auth.NewKey()
	entry, err := auth.Entry("app", key)
	if err != nil {
		t.Fatal(err)
	}
	base := `, "mode": "monitor", "client_keys_file": "` + writeFile(t, "keys.txt", entry) + `"`
	tg := newTestGateway(t, base+`, "daily_requests": 1`, nil)
	if got := tg.send(key); got != http.StatusOK {
		t.Fatalf("first request: status = %d, want 200", got)
	}

	tg.reloadWith(base + `, "daily_requests": 2`)
	if got := tg.send(key); got != http.StatusOK {
		t.Errorf("one more request under the raised budget: status = %d, want 200", got)
	}
	if got := tg.send(key); got != http.StatusTooManyRequests {
		t.Errorf("third request: status = %d, want 429", got)
	}
}

func TestReloadWarnsAboutListenerSettings(t *testing.T) {
	tg := newTestGateway(t, "", nil)
	// Twice: the warning has to stay as long as file and listener differ.
	for range 2 {
		tg.log.Reset()
		tg.reloadWith(`, "mode": "monitor", "listen": "127.0.0.1:9999"`)
		if !strings.Contains(tg.log.String(), `"setting":"listen"`) {
			t.Errorf("no warning about listen: %s", tg.log)
		}
	}
	if tg.opts.listen != "127.0.0.1:8080" {
		t.Errorf("listen = %q, want the address in use", tg.opts.listen)
	}
	if got := tg.send(""); got != http.StatusOK {
		t.Errorf("status = %d, want the rest of the file applied", got)
	}
}

func TestServeReloadsOnSignal(t *testing.T) {
	tg := newTestGateway(t, "", metrics.NewRegistry())
	reload := make(chan os.Signal)
	done := make(chan error, 1)
	stop := make(chan error, 1)
	go func() { done <- serve(t.Context(), tg.gateway, reload, stop) }()

	reload <- syscall.SIGHUP
	reload <- syscall.SIGHUP // taken only once the first reload is done
	stop <- nil
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return")
	}
	if got := tg.reloads.Value("success"); got < 1 {
		t.Errorf("%v reloads counted, want at least 1", got)
	}
}
