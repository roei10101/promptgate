package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T, path string) *Log {
	t.Helper()
	l, dropped, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if dropped != 0 {
		t.Fatalf("dropped %d bytes", dropped)
	}
	return l
}

func appendN(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := range n {
		if err := l.Append(Event{RequestID: "r" + strconv.Itoa(i), Method: "POST", Path: "/v1", Status: 200, Action: "none"}); err != nil {
			t.Fatal(err)
		}
	}
}

// writeLog returns the path and the lines of a log with n records.
func writeLog(t *testing.T, n int) (path string, lines []string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "audit.jsonl")
	l := open(t, path)
	appendN(t, l, n)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path, strings.SplitAfter(strings.TrimSuffix(read(t, path), "\n"), "\n")
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The format is a contract: logs written by one version must verify with the
// next, and the hash must be reproducible with other tools.
func TestRecordFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := open(t, path)
	l.now = func() time.Time { return time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC) }
	err := l.Append(Event{RequestID: "abc", Client: "billing", Method: "POST", Path: "/v1/chat/completions",
		Status: 403, Action: "blocked", Error: "promptgate_blocked", Detectors: []string{"github_token"}, Findings: 2})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"seq":1,"time":"2026-12-25T01:02:03Z","prev":"` + strings.Repeat("0", 64) +
		`","request_id":"abc","client":"billing","method":"POST","path":"/v1/chat/completions","status":403,` +
		`"action":"blocked","error":"promptgate_blocked","detectors":["github_token"],"findings":2`
	// Computed with: printf '%s}' "$body" | sha256sum
	const hash = "d5992c01508cc49cb09992eecd1f42de6e3f7af92c9d71e192787f9324690f7e"
	if got, want := read(t, path), body+`,"hash":"`+hash+"\"}\n"; got != want {
		t.Errorf("got  %swant %s", got, want)
	}
}

func TestOpenContinuesTheChain(t *testing.T) {
	path, _ := writeLog(t, 3)
	l := open(t, path)
	if seq, _ := l.Head(); seq != 3 {
		t.Fatalf("continues from record %d, want 3", seq)
	}
	// A record longer than the first window that Open reads from the end.
	if err := l.Append(Event{Path: "/" + strings.Repeat("a", 10_000)}); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	l = open(t, path)
	appendN(t, l, 1)

	records, head, err := Verify(strings.NewReader(read(t, path)), "")
	if err != nil || records != 5 {
		t.Fatalf("Verify = %d records, %v; want 5 and no error", records, err)
	}
	if seq, hash := l.Head(); seq != 5 || hash != head {
		t.Errorf("Head = %d %s, Verify found %s", seq, hash, head)
	}
}

func TestOpenRemovesAnUnfinishedLine(t *testing.T) {
	path, lines := writeLog(t, 2)
	partial := lines[1][:40]
	if err := os.WriteFile(path, []byte(lines[0]+partial), 0o600); err != nil {
		t.Fatal(err)
	}
	l, dropped, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if dropped != int64(len(partial)) {
		t.Errorf("dropped = %d, want %d", dropped, len(partial))
	}
	appendN(t, l, 1)
	if records, _, err := Verify(strings.NewReader(read(t, path)), ""); err != nil || records != 2 {
		t.Errorf("Verify = %d records, %v", records, err)
	}
}

func TestOpenLeavesOtherFilesAlone(t *testing.T) {
	_, lines := writeLog(t, 1)
	for name, content := range map[string]string{
		"text":          "some notes\n",
		"no newline":    "some notes",
		"edited record": strings.Replace(lines[0], `"status":200`, `"status":500`, 1) + "\n",
	} {
		path := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Open(path); err == nil {
			t.Errorf("%s: opened as an audit log", name)
		}
		if got := read(t, path); got != content {
			t.Errorf("%s: the file was changed to %q", name, got)
		}
	}
	if _, _, err := Open(t.TempDir()); err == nil {
		t.Error("opened a directory")
	}
}

func TestVerifyFindsTampering(t *testing.T) {
	path, l := writeLog(t, 4)
	l[3] += "\n"
	forged, _, err := seal(record{Seq: 2, Prev: strings.Repeat("0", 64)})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ log, want string }{
		"edited":         {l[0] + strings.Replace(l[1], "r1", "rX", 1) + l[2] + l[3], "line 2: the record does not match its hash"},
		"removed":        {l[0] + l[2] + l[3], "line 2: the record does not follow"},
		"first removed":  {l[1] + l[2] + l[3], "line 1: the record does not follow"},
		"swapped":        {l[0] + l[2] + l[1] + l[3], "line 2: the record does not follow"},
		"duplicated":     {l[0] + l[0] + l[1], "line 2: the record does not follow"},
		"forged":         {l[0] + string(forged) + l[2], "line 2: the record does not follow"},
		"wrong number":   {string(forged), "line 1: the record has number 2"},
		"blank line":     {l[0] + "\n" + l[1], "line 2: not an audit record"},
		"cut mid-record": {l[0] + l[1][:50], "line 2: the line is incomplete"},
	} {
		if _, _, err := Verify(strings.NewReader(tc.log), ""); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want one containing %q", name, err, tc.want)
		}
	}
	if records, _, err := Verify(strings.NewReader(read(t, path)), ""); err != nil || records != 4 {
		t.Errorf("untouched log: %d records, %v", records, err)
	}
}

func TestVerifyExpectedHash(t *testing.T) {
	_, lines := writeLog(t, 3)
	full := strings.Join(lines, "") + "\n"
	_, second, err := Verify(strings.NewReader(lines[0]+lines[1]), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(strings.NewReader(full), second); err != nil {
		t.Errorf("hash of an earlier record: %v", err)
	}
	// Cutting whole records off the end leaves a valid chain.
	if _, _, err := Verify(strings.NewReader(lines[0]), ""); err != nil {
		t.Errorf("shortened log without an expected hash: %v", err)
	}
	for name, log := range map[string]string{"shortened": lines[0], "emptied": ""} {
		if _, _, err := Verify(strings.NewReader(log), second); !errors.Is(err, ErrUnknownHead) {
			t.Errorf("%s log: error = %v, want ErrUnknownHead", name, err)
		}
	}
}

func TestAppendFailureKeepsTheChain(t *testing.T) {
	path, _ := writeLog(t, 1)
	l := open(t, path)
	// Neither the write nor the clean-up works on a read-only file, so the
	// log must refuse to go on instead of skipping a record.
	writable := l.f
	readOnly, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	l.f = readOnly
	if err := l.Append(Event{}); err == nil {
		t.Fatal("Append succeeded on a read-only file")
	}
	l.f = writable
	if err := l.Append(Event{}); err == nil {
		t.Error("Append went on after the file could not be restored")
	}
	if seq, _ := l.Head(); seq != 1 {
		t.Errorf("Head moved to %d", seq)
	}
}

func TestConcurrentAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := open(t, path)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				if err := l.Append(Event{RequestID: "r"}); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	records, _, err := Verify(bytes.NewReader([]byte(read(t, path))), "")
	if err != nil || records != 200 {
		t.Errorf("Verify = %d records, %v; want 200", records, err)
	}
}
