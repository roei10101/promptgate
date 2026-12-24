package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/roei10101/promptgate/internal/audit"
)

type auditFile struct {
	*audit.Log
	path string
}

func newAuditFile(t *testing.T) auditFile {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return auditFile{l, path}
}

// events waits for want records, which are written just after the client has
// its response, checks the chain and returns what the records say.
func (a auditFile) events(t *testing.T, want int) []audit.Event {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if n, _ := a.Head(); n >= uint64(want) {
			break
		}
	}
	data, err := os.ReadFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if n, _, err := audit.Verify(strings.NewReader(string(data)), ""); err != nil || n != uint64(want) {
		t.Fatalf("log has %d records (%v), want %d:\n%s", n, err, want, data)
	}
	var events []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	return events
}

func TestAuditRecordsDecisions(t *testing.T) {
	key, keys := clientKey(t)
	log := newAuditFile(t)
	gw, _ := newGatewayWithCredentials(t, newUpstream(t), Config{
		ClientKeys:    keys,
		DetectorModes: map[string]Mode{"github_token": ModeRedact},
		Audit:         log.Log,
	})
	send := func(id, key, prompt string) {
		req, err := http.NewRequest(http.MethodPost, gw+"/v1/chat?key=not-for-the-log", strings.NewReader(chatBody(prompt)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set(RequestIDHeader, id)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	send("clean", key, "hello")
	log.events(t, 1)
	send("redacted", key, fakeGitHub+" and "+fakeGitHub)
	log.events(t, 2)
	send("blocked", key, fakeAWS+" and "+fakeGitHub)
	log.events(t, 3)
	send("stranger", "wrong", "hello")
	log.events(t, 4)
	resp, err := http.Get(gw + HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	base := audit.Event{Client: "billing", Method: "POST", Path: "/v1/chat"}
	event := func(id string, status int, action string, change func(*audit.Event)) audit.Event {
		e := base
		e.RequestID, e.Status, e.Action = id, status, action
		if change != nil {
			change(&e)
		}
		return e
	}
	want := []audit.Event{
		event("clean", 200, "none", nil),
		event("redacted", 200, "redacted", func(e *audit.Event) {
			e.Detectors, e.Findings = []string{"github_token"}, 2
		}),
		event("blocked", 403, "blocked", func(e *audit.Event) {
			e.Error, e.Detectors, e.Findings = "promptgate_blocked", []string{"aws_access_key_id", "github_token"}, 2
		}),
		event("stranger", 401, "rejected", func(e *audit.Event) {
			e.Client, e.Error = "", "promptgate_unauthorized"
		}),
	}
	got := log.events(t, len(want))
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("record %d:\ngot  %+v\nwant %+v", i+1, got[i], want[i])
		}
	}

	data, err := os.ReadFile(log.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{fakeAWS, fakeGitHub, key, "not-for-the-log"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("the audit log contains %q", secret)
		}
	}
}

func TestAuditRecordsCanaryLeaks(t *testing.T) {
	stream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"delta\":"+jsonString(testCanary)+"}\n\n")
	}
	for name, tc := range map[string]struct {
		upstream http.HandlerFunc
		mode     CanaryMode
		status   int
		action   string
		err      string
	}{
		"withheld":        {answer(testCanary), CanaryBlock, 502, "blocked", "promptgate_canary_leak"},
		"monitored":       {answer(testCanary), CanaryMonitor, 200, "monitored", ""},
		"stream stopped":  {stream, CanaryBlock, 200, "blocked", ""},
		"stream let pass": {stream, CanaryMonitor, 200, "monitored", ""},
	} {
		t.Run(name, func(t *testing.T) {
			log := newAuditFile(t)
			gw, _ := canaryGateway(t, tc.upstream, Config{
				Canaries: []string{testCanary}, CanaryMode: tc.mode, Audit: log.Log,
			})
			post(t, gw+"/v1/chat", "application/json", chatBody("hi"))
			e := log.events(t, 1)[0]
			if !e.CanaryLeak || e.Status != tc.status || e.Action != tc.action || e.Error != tc.err {
				t.Errorf("got %+v", e)
			}
		})
	}
}

func TestAuditFailureIsLoggedAndTrafficGoesOn(t *testing.T) {
	log := newAuditFile(t)
	_ = log.Close()
	gw, logs := canaryGateway(t, answer("hi"), Config{Audit: log.Log})
	resp, _ := post(t, gw+"/v1/chat", "application/json", chatBody("hi"))
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
	waitForAccessLines(t, logs, 1)
	if !strings.Contains(logs.String(), "cannot write to the audit log") {
		t.Errorf("failure not logged: %s", logs)
	}
}
