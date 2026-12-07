package proxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestRequestIDIsGeneratedWhenMissing(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)

	resp, _ := post(t, gw+"/v1/chat", "application/json", chatBody("hello"))

	id := resp.Header.Get(RequestIDHeader)
	if len(id) != 32 || !validRequestID(id) {
		t.Fatalf("response request ID = %q, want 32 hex characters", id)
	}
	if got := up.seen()[0].Header.Get(RequestIDHeader); got != id {
		t.Errorf("upstream saw request ID %q, client got %q", got, id)
	}
}

func TestGeneratedRequestIDsAreUnique(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)

	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		resp, _ := post(t, gw+"/v1/chat", "application/json", chatBody("hello"))
		id := resp.Header.Get(RequestIDHeader)
		if seen[id] {
			t.Fatalf("request ID %q was issued twice", id)
		}
		seen[id] = true
	}
}

func TestValidClientRequestIDIsPropagated(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)
	const clientID = "0f8fad5b-d9cb-469f-a165-70867728950e"

	req, _ := http.NewRequest(http.MethodGet, gw+"/v1/models", nil)
	req.Header.Set(RequestIDHeader, clientID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got := resp.Header.Get(RequestIDHeader); got != clientID {
		t.Errorf("response request ID = %q, want the client's %q", got, clientID)
	}
	if got := up.seen()[0].Header.Get(RequestIDHeader); got != clientID {
		t.Errorf("upstream saw request ID %q, want the client's %q", got, clientID)
	}
}

func TestInvalidClientRequestIDIsReplaced(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)

	for name, bad := range map[string]string{
		"too long":       strings.Repeat("a", maxRequestIDLen+1),
		"spaces":         "abc def",
		"json injection": `abc","level":"ERROR`,
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, gw+"/v1/models", nil)
			req.Header.Set(RequestIDHeader, bad)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()

			got := resp.Header.Get(RequestIDHeader)
			if got == bad || !validRequestID(got) {
				t.Errorf("request ID = %q, want a fresh valid ID", got)
			}
		})
	}
}

func TestHealthResponsesCarryARequestID(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)

	resp, err := http.Get(gw + HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.Header.Get(RequestIDHeader) == "" {
		t.Error("health response has no request ID")
	}
}

func TestValidRequestID(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"", false},
		{"a", true},
		{"01HZY8Q4N2V3J0K5M6P7R8S9T0", true},
		{"0f8fad5b-d9cb-469f-a165-70867728950e", true},
		{"trace:span.1_2", true},
		{strings.Repeat("x", maxRequestIDLen), true},
		{strings.Repeat("x", maxRequestIDLen+1), false},
		{"new\nline", false},
		{"quote\"", false},
		{"ünicode", false},
	} {
		if got := validRequestID(tc.id); got != tc.want {
			t.Errorf("validRequestID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestErrorResponsesAndLogsCarryTheRequestID(t *testing.T) {
	up := newUpstream(t)
	gw, logs := newGateway(t, up, ModeBlock, 0)

	resp, body := post(t, gw+"/v1/chat", "application/json", chatBody("key "+fakeAWS))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	id := resp.Header.Get(RequestIDHeader)

	var got errorBody
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("error body is not JSON: %v\n%s", err, body)
	}
	if got.Error.RequestID != id {
		t.Errorf("error body request_id = %q, want %q", got.Error.RequestID, id)
	}
	if !strings.Contains(logs.String(), `"request_id":"`+id+`"`) {
		t.Errorf("log lines do not mention request ID %q:\n%s", id, logs.String())
	}
}

func TestUpstreamErrorCarriesTheRequestID(t *testing.T) {
	up := newUpstream(t)
	gw, logs := newGateway(t, up, ModeBlock, 0)
	up.Close() // make the upstream unreachable

	req, _ := http.NewRequest(http.MethodGet, gw+"/v1/models", nil)
	req.Header.Set(RequestIDHeader, "client-id-42")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var got errorBody
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway || got.Error.RequestID != "client-id-42" {
		t.Errorf("got status %d, request_id %q; want 502 and client-id-42", resp.StatusCode, got.Error.RequestID)
	}
	if !strings.Contains(logs.String(), `"request_id":"client-id-42"`) {
		t.Errorf("upstream error log does not carry the request ID:\n%s", logs.String())
	}
}
