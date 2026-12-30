package proxy

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/roei10101/promptgate/internal/metrics"
)

func TestReadUsage(t *testing.T) {
	for name, tc := range map[string]struct {
		doc  string
		want tokenUsage
	}{
		"OpenAI chat": {
			`{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":19,"completion_tokens":10,"total_tokens":29,
			  "prompt_tokens_details":{"cached_tokens":8}}}`,
			tokenUsage{input: 19, output: 10},
		},
		"OpenAI embeddings":         {`{"data":[],"usage":{"prompt_tokens":8,"total_tokens":8}}`, tokenUsage{input: 8}},
		"OpenAI Responses":          {`{"output":[],"usage":{"input_tokens":36,"output_tokens":87}}`, tokenUsage{input: 36, output: 87}},
		"OpenAI response.completed": {`{"type":"response.completed","response":{"usage":{"input_tokens":36,"output_tokens":87}}}`, tokenUsage{input: 36, output: 87}},
		"Anthropic with cache": {
			`{"content":[],"usage":{"input_tokens":21,"cache_creation_input_tokens":100,"cache_read_input_tokens":300,"output_tokens":50}}`,
			tokenUsage{input: 421, output: 50},
		},
		"Anthropic message_start": {`{"type":"message_start","message":{"usage":{"input_tokens":25,"output_tokens":1}}}`, tokenUsage{input: 25, output: 1}},
		"Gemini": {
			`{"candidates":[],"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":20,"thoughtsTokenCount":30,"totalTokenCount":57}}`,
			tokenUsage{input: 7, output: 50},
		},
		"Gemini array": {
			`[{"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":2}},{"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":9}}]`,
			tokenUsage{input: 7, output: 9},
		},
		"Ollama generate": {`{"response":"The sky","done":true,"prompt_eval_count":26,"eval_count":290}`, tokenUsage{input: 26, output: 290}},
		"null usage":      {`{"choices":[],"usage":null}`, tokenUsage{}},
		"text about usage": {
			`{"content":"\"usage\":{\"input_tokens\":5}"}`,
			tokenUsage{},
		},
		"out of range": {`{"usage":{"input_tokens":-5,"output_tokens":9223372036854775807}}`, tokenUsage{output: maxTokens}},
		"not JSON":     {`"usage" of the API`, tokenUsage{}},
	} {
		if got := readUsage([]byte(tc.doc)); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestPromptSizeLeavesOutFiles(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"text","text":"What is this?"},
		{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAAAAAAAAAAAAAA"}},
		{"type":"image","source":{"type":"base64","data":"AAAAAAAAAAAAAAAA"}}]}]}`
	want := int64(len("user" + "text" + "What is this?" + "image_url" + "image" + "base64"))
	if got := promptSize([]byte(body)); got != want {
		t.Errorf("promptSize = %d, want %d", got, want)
	}
}

// wantTokens checks the token counts in the access line of the only request.
func wantTokens(t *testing.T, logs *syncBuffer, input, output float64, estimated bool) {
	t.Helper()
	line := waitForAccessLines(t, logs, 1)[0]
	gotEstimated, _ := line["tokens_estimated"].(bool)
	if line["input_tokens"] != input || line["output_tokens"] != output || gotEstimated != estimated {
		t.Errorf("got %v input, %v output, estimated %v; want %v, %v, %v",
			line["input_tokens"], line["output_tokens"], gotEstimated, input, output, estimated)
	}
}

func meteredConfig() (Config, *metrics.Registry) {
	reg := metrics.NewRegistry()
	return Config{Metrics: NewMetrics(reg)}, reg
}

func TestTokensOfAPlainResponseAreCounted(t *testing.T) {
	const doc = `{"choices":[],"usage":{"prompt_tokens":19,"completion_tokens":10}}`
	cfg, reg := meteredConfig()
	gw, logs := canaryGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, doc)
	}, cfg)
	if _, body := post(t, gw+"/v1/chat/completions", "application/json", chatBody("hi")); body != doc {
		t.Errorf("body = %s", body)
	}
	wantTokens(t, logs, 19, 10, false)
	text := scrape(t, reg)
	for _, want := range []string{`promptgate_tokens_total{direction="input"} 19`, `promptgate_tokens_total{direction="output"} 10`} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in the metrics:\n%s", want, text)
		}
	}
}

func TestTokensOfAStreamAreCounted(t *testing.T) {
	events := []string{
		"event: message_start\ndata: " + `{"type":"message_start","message":{"usage":{"input_tokens":25,"output_tokens":1}}}` + "\n\n",
		"event: content_block_delta\r\ndata: " + `{"delta":{"type":"text_delta","text":"Hello"}}` + "\r\n\r\n",
		"event: message_delta\ndata: " + `{"type":"message_delta","usage":{"output_tokens":15}}` + "\n\n",
	}
	cfg, _ := meteredConfig()
	gw, logs := canaryGateway(t, sse(events...), cfg)
	if _, body := post(t, gw+"/v1/messages", "application/json", chatBody("hi")); body != strings.Join(events, "") {
		t.Errorf("body = %q", body)
	}
	wantTokens(t, logs, 25, 15, false)
}

func TestTokensOfLineDelimitedJSONAreCounted(t *testing.T) {
	cfg, _ := meteredConfig()
	gw, logs := canaryGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		// No newline after the last line.
		_, _ = io.WriteString(w, `{"message":{"content":"Hi"},"done":false}`+"\n"+
			`{"message":{"content":""},"done":true,"prompt_eval_count":26,"eval_count":3}`)
	}, cfg)
	post(t, gw+"/api/chat", "application/json", chatBody("hi"))
	wantTokens(t, logs, 26, 3, false)
}

func TestTokensOfAStreamWithoutUsageAreEstimated(t *testing.T) {
	cfg, _ := meteredConfig()
	gw, logs := canaryGateway(t, sse(chatDelta("Hello "), chatDelta("world"), "data: [DONE]\n\n"), cfg)
	post(t, gw+"/v1/chat/completions", "application/json", `{"messages":[{"content":"12345678"}]}`)
	wantTokens(t, logs, 2, 3, true)
}

func TestTokensOfAnAbandonedStreamAreEstimated(t *testing.T) {
	cfg, _ := meteredConfig()
	release := make(chan struct{})
	gw, logs := canaryGateway(t, func(w http.ResponseWriter, r *http.Request) {
		sse("data: "+`{"message":{"usage":{"input_tokens":25,"output_tokens":1}}}`+"\n\n", chatDelta(strings.Repeat("word", 10)))(w, r)
		<-release
	}, cfg)
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gw+"/v1/messages", strings.NewReader(chatBody("hi")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := bufio.NewScanner(resp.Body)
	for lines.Scan() {
		if strings.Contains(lines.Text(), "wordword") {
			break
		}
	}
	cancel()
	wantTokens(t, logs, 25, 10, true)
}

func TestResponsesWithoutTokens(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"list of models": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o-mini"}]}`)
		},
		"error": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "data: overloaded\n\n")
		},
		"audio": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "audio/mpeg")
			_, _ = io.WriteString(w, "ID3")
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := meteredConfig()
			gw, logs := canaryGateway(t, handler, cfg)
			post(t, gw+"/v1/anything", "application/json", chatBody("hi"))
			if line := waitForAccessLines(t, logs, 1)[0]; line["input_tokens"] != nil || line["output_tokens"] != nil {
				t.Errorf("access line = %v, want no tokens", line)
			}
		})
	}
}

func TestTokensOfAnOversizedResponseAreEstimated(t *testing.T) {
	cfg, _ := meteredConfig()
	cfg.MaxBodyBytes = 64
	gw, logs := canaryGateway(t, answer(strings.Repeat("a", 200)), cfg)
	post(t, gw+"/v1/chat/completions", "application/json", `{"content":"12345678"}`)
	wantTokens(t, logs, 2, 0, true)
}

func TestTokensOfAWithheldResponseAreCounted(t *testing.T) {
	cfg, _ := meteredConfig()
	cfg.Canaries = []string{testCanary}
	gw, logs := canaryGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"content":"`+testCanary+`","usage":{"input_tokens":5,"output_tokens":6}}`)
	}, cfg)
	if resp, _ := post(t, gw+"/v1/messages", "application/json", chatBody("hi")); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	wantTokens(t, logs, 5, 6, false)
}
