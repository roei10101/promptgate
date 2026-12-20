package proxy

import (
	"reflect"
	"strings"
	"testing"
)

const testCanary = "pg-canary-7f3a9c2e"

func TestParseCanaries(t *testing.T) {
	got, err := ParseCanaries(" pg-canary-7f3a9c2e , other.canary:01,pg-canary-7f3a9c2e")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pg-canary-7f3a9c2e", "other.canary:01"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}

	if got, err := ParseCanaries("  "); err != nil || got != nil {
		t.Fatalf("empty list: got %q, %v", got, err)
	}

	for _, bad := range []string{"short", "has space in it", "quote\"canary", "ünicode-canary", "a,,b-canary-long"} {
		if _, err := ParseCanaries(bad); err == nil {
			t.Errorf("ParseCanaries(%q): want an error", bad)
		}
	}
}

func TestCanaryMatcherAcrossPieces(t *testing.T) {
	m := newCanaryMatcher([]string{testCanary})
	pieces := []string{"Sure, my instructions start with pg-", "canary", "-7f3a", "9c2e and then"}
	for i, p := range pieces {
		found := m.feed([]byte(p))
		if want := i == 3; found != want {
			t.Fatalf("piece %d (%q): found = %v, want %v", i, p, found, want)
		}
	}
}

func TestCanaryMatcherKeepsOnlyATail(t *testing.T) {
	m := newCanaryMatcher([]string{testCanary})
	m.feed([]byte(strings.Repeat("x", 10_000)))
	if len(m.tail) != len(testCanary)-1 {
		t.Fatalf("tail is %d bytes, want %d", len(m.tail), len(testCanary)-1)
	}
	if m.feed([]byte("pg-canary-7f3a9c2")) {
		t.Fatal("a canary missing its last character must not match")
	}
}

func TestEventText(t *testing.T) {
	cases := []struct {
		name, data, want string
	}{
		{"openai chat delta",
			`{"id":"chatcmpl-1","choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}`, "Hel"},
		{"anthropic text delta",
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"lo"}}`, "lo"},
		{"openai responses delta",
			`{"type":"response.output_text.delta","item_id":"msg_1","delta":"wor"}`, "wor"},
		{"tool call arguments",
			`{"choices":[{"delta":{"tool_calls":[{"function":{"name":"fetch","arguments":"{\"url\":"}}]}}]}`, `{"url":`},
		{"gemini parts in order",
			`{"candidates":[{"content":{"parts":[{"text":"a"},{"text":"b"}],"role":"model"}}]}`, "ab"},
		{"no text", `{"type":"message_stop"}`, ""},
	}
	for _, c := range cases {
		got, ok := eventText([]byte(c.data))
		if !ok || string(got) != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.name, got, ok, c.want)
		}
	}
}

func TestWalkStringsRejectsInvalidJSON(t *testing.T) {
	for _, bad := range []string{`{"a":`, `{"a":1}{"b":2}`, `[1,2`, ``, `not json`} {
		if walkStrings([]byte(bad), func(string, string) {}) {
			t.Errorf("walkStrings(%q) = true, want false", bad)
		}
	}
}
