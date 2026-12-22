package proxy

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/auth"
)

// newGatewayWithCredentials starts a gateway in front of up; cfg sets the
// credential options under test.
func newGatewayWithCredentials(t *testing.T, up *upstream, cfg Config) (string, *syncBuffer) {
	t.Helper()
	target, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	cfg.Upstream = target
	cfg.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL, logs
}

// clientKey returns a new gateway key for a client named billing, and the
// key set that accepts it.
func clientKey(t *testing.T) (string, *auth.Keys) {
	t.Helper()
	key := auth.NewKey()
	entry, err := auth.Entry("billing", key)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := auth.Parse(strings.NewReader(entry))
	if err != nil {
		t.Fatal(err)
	}
	return key, keys
}

func postWithHeaders(t *testing.T, url string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(chatBody("hello")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestClientKeyIsAcceptedInEveryCredentialHeader(t *testing.T) {
	key, keys := clientKey(t)
	for header, value := range map[string]string{
		"Authorization":  "bearer " + key,
		"X-Api-Key":      key,
		"X-Goog-Api-Key": key,
		"Api-Key":        key,
	} {
		up := newUpstream(t)
		gw, logs := newGatewayWithCredentials(t, up, Config{ClientKeys: keys})
		resp, body := postWithHeaders(t, gw+"/v1/chat/completions", map[string]string{header: value})
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status = %d, body %s", header, resp.StatusCode, body)
			continue
		}
		if got := up.seen()[0].Header.Get(header); got != "" {
			t.Errorf("%s: the gateway key was forwarded to the upstream", header)
		}
		if line := waitForAccessLines(t, logs, 1)[0]; line["client"] != "billing" {
			t.Errorf("%s: access log client = %v, want billing", header, line["client"])
		}
		if strings.Contains(logs.String(), key) {
			t.Errorf("%s: the log contains the key", header)
		}
	}
}

func TestRequestsWithoutAValidClientKeyAreRejected(t *testing.T) {
	key, keys := clientKey(t)
	for name, headers := range map[string]map[string]string{
		"no key":       nil,
		"unknown key":  {"Authorization": "Bearer " + auth.NewKey()},
		"wrong scheme": {"Authorization": "Basic " + key},
		"empty key":    {"X-Api-Key": ""},
		"other header": {"X-Token": key},
	} {
		up := newUpstream(t)
		gw, logs := newGatewayWithCredentials(t, up, Config{ClientKeys: keys})
		resp, body := postWithHeaders(t, gw+"/v1/chat/completions", headers)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, `"type":"promptgate_unauthorized"`) {
			t.Errorf("%s: status = %d, body %s", name, resp.StatusCode, body)
		}
		if resp.Header.Get("WWW-Authenticate") != "Bearer" || resp.Header.Get(ActionHeader) != "rejected" {
			t.Errorf("%s: headers = %v", name, resp.Header)
		}
		if len(up.seen()) != 0 {
			t.Errorf("%s: the request reached the upstream", name)
		}
		if !strings.Contains(logs.String(), "client not authenticated") {
			t.Errorf("%s: rejection not logged: %s", name, logs)
		}
	}
}

func TestClientKeysAlsoGuardRequestsThatAreNotInspected(t *testing.T) {
	_, keys := clientKey(t)
	up := newUpstream(t)
	gw, _ := newGatewayWithCredentials(t, up, Config{ClientKeys: keys})

	resp, _ := post(t, gw+"/v1/files", "text/plain", "hello")
	if resp.StatusCode != http.StatusUnauthorized || len(up.seen()) != 0 {
		t.Errorf("status = %d, upstream requests = %d", resp.StatusCode, len(up.seen()))
	}
}

func TestHealthCheckNeedsNoClientKey(t *testing.T) {
	_, keys := clientKey(t)
	gw, _ := newGatewayWithCredentials(t, newUpstream(t), Config{ClientKeys: keys})

	resp, err := http.Get(gw + HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestClientMayBringItsOwnProviderKey(t *testing.T) {
	key, keys := clientKey(t)
	up := newUpstream(t)
	gw, _ := newGatewayWithCredentials(t, up, Config{ClientKeys: keys})

	postWithHeaders(t, gw+"/v1/messages", map[string]string{
		"Authorization": "Bearer " + key,
		"X-Api-Key":     "provider-credential",
	})
	got := up.seen()[0].Header
	if got.Get("X-Api-Key") != "provider-credential" || got.Get("Authorization") != "" {
		t.Error("want the provider key forwarded and the gateway key removed")
	}
}

func TestUpstreamKeyReplacesClientCredentials(t *testing.T) {
	key, keys := clientKey(t)
	for header, want := range map[string]string{
		"":               "Bearer provider-credential",
		"authorization":  "Bearer provider-credential",
		"x-api-key":      "provider-credential",
		"X-Goog-Api-Key": "provider-credential",
		"api-key":        "provider-credential",
	} {
		up := newUpstream(t)
		gw, logs := newGatewayWithCredentials(t, up, Config{
			ClientKeys: keys, UpstreamKey: "provider-credential", UpstreamKeyHeader: header,
		})
		// The client also names Authorization as a hop-by-hop header, which
		// must not make the proxy drop the injected one.
		resp, _ := postWithHeaders(t, gw+"/v1/chat/completions", map[string]string{
			"Authorization": "Bearer " + key,
			"X-Api-Key":     "client-credential",
			"Api-Key":       "client-credential",
			"Connection":    "Authorization, X-Api-Key",
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%q: status = %d", header, resp.StatusCode)
		}

		sentIn := "Authorization"
		if header != "" {
			sentIn = http.CanonicalHeaderKey(header)
		}
		for _, name := range credentialHeaders {
			wantValue := ""
			if name == sentIn {
				wantValue = want
			}
			if got := up.seen()[0].Header.Get(name); got != wantValue {
				t.Errorf("%q: upstream got %s = %q, want %q", header, name, got, wantValue)
			}
		}
		if strings.Contains(logs.String(), "provider-credential") {
			t.Errorf("%q: the log contains the upstream key", header)
		}
	}
}

func TestInvalidUpstreamKeyIsRejectedAtStartup(t *testing.T) {
	target := &url.URL{Scheme: "https", Host: "api.example"}
	for want, cfg := range map[string]Config{
		"contains whitespace":         {UpstreamKey: "first\nsecond"},
		"unknown upstream key header": {UpstreamKey: "k", UpstreamKeyHeader: "Cookie"},
	} {
		cfg.Upstream = target
		_, err := New(cfg)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want one containing %q", err, want)
		}
		if err != nil && strings.Contains(err.Error(), "second") {
			t.Errorf("error repeats the key: %v", err)
		}
	}
}
