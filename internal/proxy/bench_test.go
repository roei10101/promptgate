package proxy

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/detect"
)

// benchBody returns a chat-completions request whose messages hold roughly
// size bytes of text. When secret is non-empty it is placed in the last
// message, as a pasted log or config file usually is.
func benchBody(b *testing.B, size int, secret string) []byte {
	b.Helper()
	const turn = "Here is the stack trace from the failing job, can you tell " +
		"me which goroutine holds the lock? goroutine 17 [semacquire]: " +
		"sync.runtime_SemacquireMutex(0xc000124008, 0x0, 0x1)\n"
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	var msgs []message
	total := 0
	for total < size {
		content := strings.Repeat(turn, 8)
		msgs = append(msgs, message{"user", content})
		total += len(content)
	}
	msgs[len(msgs)-1].Content += secret
	body, err := json.Marshal(map[string]any{
		"model":       "example-model",
		"temperature": 0.2,
		"messages":    msgs,
	})
	if err != nil {
		b.Fatal(err)
	}
	return body
}

func BenchmarkInspectJSON(b *testing.B) {
	detectors := detect.Secrets()
	cases := []struct {
		name   string
		size   int
		secret string
	}{
		{"clean/4KB", 4 << 10, ""},
		{"clean/64KB", 64 << 10, ""},
		{"dirty/64KB", 64 << 10, " key=" + fakeAWS},
	}
	for _, c := range cases {
		body := benchBody(b, c.size, c.secret)
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, _, ok := inspectJSON(body, detectors, nil, nil); !ok {
					b.Fatal("body did not parse")
				}
			}
		})
	}
}

// BenchmarkGateway measures a full request through the handler, including
// buffering, inspection and the round trip to a local upstream. In block
// mode a dirty request is answered without contacting the upstream.
func BenchmarkGateway(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"reply":"ok"}`)
	}))
	defer up.Close()
	target, err := url.Parse(up.URL)
	if err != nil {
		b.Fatal(err)
	}

	cases := []struct {
		name   string
		mode   Mode
		secret string
		want   int
	}{
		{"clean/block", ModeBlock, "", http.StatusOK},
		{"dirty/block", ModeBlock, " key=" + fakeAWS, http.StatusForbidden},
		{"dirty/redact", ModeRedact, " key=" + fakeAWS, http.StatusOK},
	}
	for _, c := range cases {
		h, err := New(Config{
			Upstream: target,
			Mode:     c.mode,
			Logger:   slog.New(slog.NewJSONHandler(io.Discard, nil)),
		})
		if err != nil {
			b.Fatal(err)
		}
		body := string(benchBody(b, 16<<10, c.secret))
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != c.want {
					b.Fatalf("status = %d, want %d", rec.Code, c.want)
				}
			}
		})
	}
}
