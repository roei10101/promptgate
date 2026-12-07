package proxy

import (
	"bufio"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// accessLines returns the decoded "request" lines from a JSON log buffer.
func accessLines(t *testing.T, logs *syncBuffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	sc := bufio.NewScanner(strings.NewReader(logs.String()))
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("log line is not JSON: %v\n%s", err, sc.Text())
		}
		if m["msg"] == "request" {
			lines = append(lines, m)
		}
	}
	return lines
}

// waitForAccessLines waits until the log holds want access lines. The line
// is written when the handler returns, which can be just after a streamed
// response has already reached the client.
func waitForAccessLines(t *testing.T, logs *syncBuffer, want int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		lines := accessLines(t, logs)
		if len(lines) >= want || time.Now().After(deadline) {
			if len(lines) != want {
				t.Fatalf("got %d access log lines, want %d:\n%s", len(lines), want, logs.String())
			}
			return lines
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAccessLogLineForForwardedRequest(t *testing.T) {
	up := newUpstream(t)
	gw, logs := newGateway(t, up, ModeBlock, 0)

	resp, body := post(t, gw+"/v1/chat/completions?api_key=should-not-be-logged", "application/json", chatBody("hello"))

	l := waitForAccessLines(t, logs, 1)[0]
	if l["level"] != "INFO" || l["method"] != "POST" || l["path"] != "/v1/chat/completions" {
		t.Errorf("unexpected access log line: %v", l)
	}
	if l["status"] != float64(http.StatusOK) || l["bytes"] != float64(len(body)) {
		t.Errorf("status/bytes = %v/%v, want 200/%d", l["status"], l["bytes"], len(body))
	}
	if l["request_id"] != resp.Header.Get(RequestIDHeader) {
		t.Errorf("request_id = %v, want %q", l["request_id"], resp.Header.Get(RequestIDHeader))
	}
	if d, ok := l["duration_ms"].(float64); !ok || d < 0 {
		t.Errorf("duration_ms = %v, want a non-negative number", l["duration_ms"])
	}
	if strings.Contains(logs.String(), "should-not-be-logged") {
		t.Error("the query string leaked into the log")
	}
}

func TestAccessLogRecordsGatewayErrors(t *testing.T) {
	up := newUpstream(t)
	gw, logs := newGateway(t, up, ModeBlock, 0)

	post(t, gw+"/v1/chat", "application/json", chatBody("key "+fakeGitHub))

	if l := waitForAccessLines(t, logs, 1)[0]; l["status"] != float64(http.StatusForbidden) {
		t.Fatalf("access line status = %v, want 403", l["status"])
	}
	if strings.Contains(logs.String(), fakeGitHub) {
		t.Error("the secret leaked into the log")
	}
}

func TestHealthChecksAreNotAccessLoggedAtInfo(t *testing.T) {
	up := newUpstream(t)
	gw, logs := newGateway(t, up, ModeBlock, 0)

	resp, err := http.Get(gw + HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if n := len(accessLines(t, logs)); n != 0 {
		t.Errorf("health check produced %d access log lines at the default level", n)
	}
}

// TestStreamingStillFlushesThroughTheRecorder guards against the access log
// wrapper hiding the Flush method: streamed completions must reach the
// client chunk by chunk, not when the upstream finishes.
func TestStreamingStillFlushesThroughTheRecorder(t *testing.T) {
	release := make(chan struct{})
	streaming := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: second\n\n")
	}))
	t.Cleanup(streaming.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	target, _ := url.Parse(streaming.URL)
	h, err := New(Config{Upstream: target, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(h)
	t.Cleanup(gw.Close)

	resp, err := http.Get(gw.URL + "/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		got <- line
	}()
	select {
	case line := <-got:
		if line != "data: first\n" {
			t.Fatalf("first streamed line = %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first chunk was not flushed before the upstream finished")
	}
	close(release)
}

func TestStatusRecorderDefaultsAndCounts(t *testing.T) {
	rr := httptest.NewRecorder()
	rec := &statusRecorder{ResponseWriter: rr}

	_, _ = rec.Write([]byte("hello"))
	rec.WriteHeader(http.StatusTeapot) // too late: the first write already sent 200
	_, _ = rec.Write([]byte(" world"))

	if rec.status != http.StatusOK || rec.bytes != 11 {
		t.Errorf("status/bytes = %d/%d, want 200/11", rec.status, rec.bytes)
	}
	if rec.Unwrap() != rr {
		t.Error("Unwrap does not return the wrapped writer")
	}
}
