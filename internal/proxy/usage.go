package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

// tokenUsage is how many tokens a request and its answer took.
type tokenUsage struct {
	input, output int64
	// estimated is set when the upstream did not report all of it.
	estimated bool
}

// maxTokens bounds a single reported count, so that adding a few of them up
// cannot overflow.
const maxTokens = 1 << 40

// count is a token count in a response. Anything negative or absurdly large
// is brought back into range instead of being trusted.
type count int64

func (c count) tokens() int64 { return min(max(int64(c), 0), maxTokens) }

// usageFields is the "usage" object of the OpenAI and Anthropic APIs.
type usageFields struct {
	// OpenAI Chat Completions and Embeddings. Cached tokens are included.
	PromptTokens     count `json:"prompt_tokens"`
	CompletionTokens count `json:"completion_tokens"`
	// OpenAI Responses and Anthropic Messages.
	InputTokens  count `json:"input_tokens"`
	OutputTokens count `json:"output_tokens"`
	// Anthropic counts what went through its cache apart from input_tokens.
	CacheCreationTokens count `json:"cache_creation_input_tokens"`
	CacheReadTokens     count `json:"cache_read_input_tokens"`
}

// usageDocument holds the places where LLM APIs report usage, in a whole
// response or in one event of a stream.
type usageDocument struct {
	Usage usageFields `json:"usage"`
	// Anthropic's message_start event.
	Message struct {
		Usage usageFields `json:"usage"`
	} `json:"message"`
	// The response.completed event of the OpenAI Responses API.
	Response struct {
		Usage usageFields `json:"usage"`
	} `json:"response"`
	// Gemini. Cached tokens are included in the prompt.
	UsageMetadata struct {
		Prompt     count `json:"promptTokenCount"`
		ToolPrompt count `json:"toolUsePromptTokenCount"`
		Candidates count `json:"candidatesTokenCount"`
		Thoughts   count `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
	// Ollama's own API.
	PromptEvalCount count `json:"prompt_eval_count"`
	EvalCount       count `json:"eval_count"`
}

// readUsage returns the usage reported in a JSON document, or zero.
func readUsage(data []byte) tokenUsage {
	if !bytes.Contains(data, []byte(`"usage`)) && !bytes.Contains(data, []byte(`eval_count"`)) {
		return tokenUsage{} // most events of a stream; spare the parsing
	}
	if trimmed := bytes.TrimLeft(data, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '[' {
		// Gemini streams an array of responses when not asked for events.
		var docs []json.RawMessage
		if json.Unmarshal(data, &docs) != nil {
			return tokenUsage{}
		}
		var u tokenUsage
		for _, doc := range docs {
			if !bytes.HasPrefix(doc, []byte("[")) {
				u.raise(readUsage(doc))
			}
		}
		return u
	}

	var doc usageDocument
	// Some names have another meaning elsewhere: "response" is the generated
	// text in Ollama's API. The fields of the right type are filled in anyway.
	var otherType *json.UnmarshalTypeError
	if err := json.Unmarshal(data, &doc); err != nil && !errors.As(err, &otherType) {
		return tokenUsage{}
	}
	var u tokenUsage
	for _, f := range []usageFields{doc.Usage, doc.Message.Usage, doc.Response.Usage} {
		u.raise(tokenUsage{
			input: f.PromptTokens.tokens() + f.InputTokens.tokens() +
				f.CacheCreationTokens.tokens() + f.CacheReadTokens.tokens(),
			output: f.CompletionTokens.tokens() + f.OutputTokens.tokens(),
		})
	}
	u.raise(tokenUsage{
		input:  doc.UsageMetadata.Prompt.tokens() + doc.UsageMetadata.ToolPrompt.tokens(),
		output: doc.UsageMetadata.Candidates.tokens() + doc.UsageMetadata.Thoughts.tokens(),
	})
	u.raise(tokenUsage{input: doc.PromptEvalCount.tokens(), output: doc.EvalCount.tokens()})
	return u
}

// raise takes over the larger counts of o. The events of a stream repeat
// running totals, so they must not be added up.
func (u *tokenUsage) raise(o tokenUsage) {
	u.input = max(u.input, o.input)
	u.output = max(u.output, o.output)
}

// estimateTokens guesses how many tokens a text of size bytes has: about
// four bytes each, the usual rule of thumb for English.
func estimateTokens(size int64) int64 { return (size + 3) / 4 }

// promptSize returns how many bytes of text a request body holds. Images and
// other files, which are sent as base64, are left out: their size says
// nothing about the tokens they take.
func promptSize(body []byte) int64 {
	var size int64
	ok := walkStrings(body, func(key, value string) {
		if key != "data" && !strings.HasPrefix(value, "data:") {
			size += int64(len(value))
		}
	})
	if !ok {
		return int64(len(body))
	}
	return size
}

// countsTokens reports whether the usage in responses is read. It is not
// when nothing would come of it, because it takes the gateway to decompress
// and parse them.
func (g *gateway) countsTokens() bool { return g.cfg.Metrics != nil || g.cfg.Budget != nil }

// meterResponse makes resp count its tokens while it is copied to the
// client. The bytes that pass through are not changed or held back.
func (g *gateway) meterResponse(resp *http.Response) {
	if resp.Body == nil || resp.Body == http.NoBody || resp.StatusCode == http.StatusSwitchingProtocols {
		return
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	m := &usageMeter{
		src:   resp.Body,
		limit: g.cfg.MaxBodyBytes,
		ok:    resp.StatusCode < http.StatusBadRequest,
		rec:   recorderOf(resp.Request.Context()),
	}
	switch mediaType {
	case "text/event-stream":
		m.stream, m.text = true, eventGeneratedText
	case "application/x-ndjson", "application/jsonl":
		m.stream, m.text = true, func(line []byte) []byte {
			text, _ := eventText(line)
			return text
		}
	default:
		if !isJSON(mediaType) {
			return
		}
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		// The upstream compressed it although the gateway did not ask for
		// that. Only the size of the prompt is left to go by.
		m.unreadable = true
	}
	resp.Body = m
}

// usageMeter reads the token counts in a body as it passes through, and
// leaves them in rec when the body ends or is closed early.
type usageMeter struct {
	src    io.ReadCloser
	limit  int64 // most bytes to keep of a document or a line
	ok     bool  // the upstream did not answer with an error
	stream bool  // one JSON document per line instead of a single one
	text   func(line []byte) []byte
	rec    *statusRecorder

	pending    []byte // the document or the line read so far
	unreadable bool   // compressed, or longer than limit
	reported   tokenUsage
	generated  int64 // bytes of generated text in a stream
	done       bool
}

func (m *usageMeter) Read(p []byte) (int, error) {
	n, err := m.src.Read(p)
	m.feed(p[:n])
	if err != nil {
		m.finish(err == io.EOF)
	}
	return n, err
}

func (m *usageMeter) Close() error {
	m.finish(false)
	return m.src.Close()
}

func (m *usageMeter) feed(data []byte) {
	if m.done || m.unreadable {
		return
	}
	if m.stream {
		for {
			line, rest, found := bytes.Cut(data, []byte("\n"))
			if !found {
				break
			}
			m.endLine(line)
			data = rest
		}
	}
	if int64(len(m.pending)+len(data)) > m.limit {
		m.unreadable, m.pending = true, nil
		return
	}
	m.pending = append(m.pending, data...)
}

// endLine reads a line of a stream, of which rest is the part that is not in
// pending yet.
func (m *usageMeter) endLine(rest []byte) {
	line := rest
	if len(m.pending) > 0 {
		m.pending = append(m.pending, rest...)
		line = m.pending
		m.pending = m.pending[:0]
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	m.generated += int64(len(m.text(line)))
	m.reported.raise(readUsage(bytes.TrimPrefix(line, []byte("data:"))))
}

// finish settles the count. complete tells whether the whole body was read.
//
// Counting only what is reported would let a client escape its budget by
// hanging up before the end of a stream, where the totals are, or by not
// asking for them, which OpenAI's API makes the default. Those are estimated.
func (m *usageMeter) finish(complete bool) {
	if m.done {
		return
	}
	m.done = true
	if !m.unreadable {
		if m.stream {
			m.endLine(nil)
		} else {
			m.reported.raise(readUsage(m.pending))
		}
	}
	m.pending = nil

	u := m.reported
	if m.ok && (m.stream || m.unreadable || !complete) {
		if u.input == 0 {
			u.input = estimateTokens(m.rec.promptSize)
			u.estimated = u.input > 0
		}
		if written := estimateTokens(m.generated); written > u.output && (!complete || u.output == 0) {
			u.output = written
			u.estimated = true
		}
	}
	m.rec.usage = u
}
