package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// upgradeUpstream switches protocols and then echoes whatever it is sent.
func upgradeUpstream(w http.ResponseWriter, _ *http.Request) {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	_, _ = io.Copy(conn, rw)
}

// openUpgrade asks the gateway for a websocket and returns the answer with
// the connection it came on.
func openUpgrade(t *testing.T, gateway string) (*http.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	u, err := url.Parse(gateway)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET /v1/realtime HTTP/1.1\r\nHost: gateway\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("no answer to the upgrade: %v", err)
	}
	return resp, conn, br
}

func TestUpgradeWithCanariesFollowsThePolicy(t *testing.T) {
	t.Run("reject", func(t *testing.T) {
		gw, logs := canaryGateway(t, upgradeUpstream, Config{Canaries: []string{testCanary}})
		resp, _, _ := openUpgrade(t, gw)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "promptgate_uninspectable") {
			t.Fatalf("answer = %d %s, want 502 promptgate_uninspectable", resp.StatusCode, body)
		}
		if got := resp.Header.Get(ActionHeader); got != "rejected" {
			t.Errorf("%s = %q, want rejected", ActionHeader, got)
		}
		if strings.Contains(logs.String(), "upstream request failed") {
			t.Errorf("a policy decision was logged as an upstream failure: %s", logs)
		}
	})
	t.Run("forward", func(t *testing.T) {
		gw, _ := canaryGateway(t, upgradeUpstream, Config{Canaries: []string{testCanary}, Uninspectable: UninspectableForward})
		resp, conn, br := openUpgrade(t, gw)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status = %d, want 101", resp.StatusCode)
		}
		_, _ = io.WriteString(conn, "ping")
		got := make([]byte, 4)
		if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
			t.Errorf("echo = %q, %v", got, err)
		}
	})
}
