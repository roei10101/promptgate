package auth

import (
	"strings"
	"testing"
)

func entry(t *testing.T, name, key string) string {
	t.Helper()
	e, err := Entry(name, key)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNewKeysAreDistinctAndPrefixed(t *testing.T) {
	a, b := NewKey(), NewKey()
	if a == b {
		t.Error("two generated keys are equal")
	}
	if !strings.HasPrefix(a, "pgk_") || len(a) != len("pgk_")+43 {
		t.Errorf("unexpected key format, length %d", len(a))
	}
}

func TestEntryDoesNotContainTheKey(t *testing.T) {
	key := NewKey()
	if e := entry(t, "billing", key); strings.Contains(e, key) || !strings.HasPrefix(e, "billing:") {
		t.Errorf("entry = %q", e)
	}
}

func TestKeysFindTheirClient(t *testing.T) {
	oldKey, newKey, agentKey := NewKey(), NewKey(), NewKey()
	file := "# issued 2026-12\r\n\n" +
		entry(t, "billing", oldKey) + "\r\n" +
		entry(t, "billing", newKey) + "\n  " +
		entry(t, "ci-agent", agentKey) + "  \n"
	keys, err := Parse(strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	if keys.Len() != 3 {
		t.Errorf("Len = %d, want 3", keys.Len())
	}
	for key, want := range map[string]string{oldKey: "billing", newKey: "billing", agentKey: "ci-agent"} {
		if got, ok := keys.Client(key); !ok || got != want {
			t.Errorf("Client = %q, %v, want %q", got, ok, want)
		}
	}
	for _, key := range []string{"", NewKey(), agentKey + "x", strings.TrimPrefix(entry(t, "billing", oldKey), "billing:")} {
		if name, ok := keys.Client(key); ok {
			t.Errorf("an unknown key was accepted as %q", name)
		}
	}
}

func TestParseRejects(t *testing.T) {
	key := NewKey()
	valid := entry(t, "a", key)
	cases := map[string]string{
		"":                               "no client keys found",
		"# nothing here\n":               "no client keys found",
		"\nbilling":                      "line 2: want name:sha256-hex",
		"billing:abc123":                 "want the SHA-256",
		"bil ling:" + valid[2:]:          "client name may only contain",
		":" + valid[2:]:                  "client name must be",
		valid + "\nb:" + valid[2:]:       "client b has the same key as a",
		strings.Repeat("a", 65) + ":abc": "client name must be",
	}
	for file, want := range cases {
		_, err := Parse(strings.NewReader(file))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) error = %v, want one containing %q", file, err, want)
		}
	}
}

// Pasting the key instead of its hash is the likely mistake, and the error
// for it goes to a terminal or a log.
func TestParseErrorsDoNotRepeatAPastedKey(t *testing.T) {
	key := NewKey()
	for _, line := range []string{key, "billing:" + key, key + ":billing"} {
		_, err := Parse(strings.NewReader(line))
		if err == nil {
			t.Fatal("a plain key was accepted")
		}
		if strings.Contains(err.Error(), key) {
			t.Errorf("error repeats the key: %v", err)
		}
	}
}
