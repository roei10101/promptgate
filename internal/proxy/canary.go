package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// A canary is a random marker placed in a system prompt. It has no reason to
// appear in a model's answer, so seeing it in a response means the model is
// repeating its instructions, typically because a prompt injection asked it
// to.

// MinCanaryLength is the shortest canary accepted. Shorter values would
// match ordinary text and turn every answer into a false positive.
const MinCanaryLength = 8

// ParseCanaries parses a comma-separated list of canaries. Each one must be
// at least MinCanaryLength characters of ASCII letters, digits, '-', '_',
// '.' or ':'. Those characters are never escaped in JSON, so a canary can be
// found in a response body as written, without decoding it first. An empty
// string yields nil: responses are not scanned.
func ParseCanaries(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var canaries []string
	seen := make(map[string]bool)
	for _, c := range strings.Split(s, ",") {
		c = strings.TrimSpace(c)
		if err := checkCanary(c); err != nil {
			return nil, err
		}
		if !seen[c] {
			seen[c] = true
			canaries = append(canaries, c)
		}
	}
	return canaries, nil
}

func checkCanary(c string) error {
	if len(c) < MinCanaryLength {
		return fmt.Errorf("canary %q is too short (want at least %d characters)", c, MinCanaryLength)
	}
	for _, r := range c {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return fmt.Errorf("canary %q contains %q (want ASCII letters, digits, '-', '_', '.' or ':')", c, r)
		}
	}
	return nil
}

// canaryMatcher finds canaries in text that arrives in pieces, such as the
// tokens of a streamed answer. It keeps the end of what it has seen, just
// long enough to catch a canary split across two pieces.
type canaryMatcher struct {
	canaries []string
	keep     int
	tail     []byte
}

func newCanaryMatcher(canaries []string) *canaryMatcher {
	longest := 0
	for _, c := range canaries {
		longest = max(longest, len(c))
	}
	return &canaryMatcher{canaries: canaries, keep: longest - 1}
}

// feed adds the next piece of text and reports whether a canary is now
// complete, counting text from earlier pieces.
func (m *canaryMatcher) feed(text []byte) bool {
	if len(text) == 0 {
		return false
	}
	buf := make([]byte, 0, len(m.tail)+len(text))
	buf = append(append(buf, m.tail...), text...)
	for _, c := range m.canaries {
		if bytes.Contains(buf, []byte(c)) {
			return true
		}
	}
	if len(buf) > m.keep {
		buf = buf[len(buf)-m.keep:]
	}
	m.tail = bytes.Clone(buf)
	return false
}

// textKeys are the fields that hold generated text in the streamed events
// of common LLM APIs: "content" (OpenAI-style chat deltas), "text"
// (Anthropic text deltas, Gemini parts), "delta" (OpenAI Responses API),
// and the incremental arguments of tool calls, which are a way out too.
var textKeys = map[string]bool{
	"content": true, "text": true, "delta": true, "arguments": true, "partial_json": true,
}

// eventText returns the generated text in one JSON event, in document
// order: the string values of the fields named in textKeys. ok is false
// when data is not a single JSON value.
func eventText(data []byte) (text []byte, ok bool) {
	ok = walkStrings(data, func(key, value string) {
		if textKeys[key] {
			text = append(text, value...)
		}
	})
	return text, ok
}

// walkStrings calls fn for every string value in a JSON document, in
// document order, with the key it belongs to ("" inside arrays and at the
// top level). It reports false when data is not a single valid JSON value.
func walkStrings(data []byte, fn func(key, value string)) bool {
	type frame struct {
		object  bool
		wantKey bool
		key     string
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []frame
	values := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return values == 1 && len(stack) == 0
		}
		if err != nil {
			return false
		}
		var top *frame
		if n := len(stack); n > 0 {
			top = &stack[n-1]
		} else {
			values++
		}
		key := ""
		if top != nil && top.object {
			if s, isKey := tok.(string); isKey && top.wantKey {
				top.key, top.wantKey = s, false
				continue
			}
			key, top.wantKey = top.key, true
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, frame{object: true, wantKey: true})
			case '[':
				stack = append(stack, frame{})
			default:
				stack = stack[:len(stack)-1]
			}
		case string:
			fn(key, t)
		}
	}
}
