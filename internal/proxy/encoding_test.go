package proxy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func postEncoded(t *testing.T, url, encoding string, body []byte) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", encoding)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// Before gzip support, a compressed body did not parse as JSON and was
// forwarded uninspected: a client could bypass the gateway by compressing.
func TestGzipBodyWithSecretIsBlocked(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)

	resp := postEncoded(t, gw+"/v1/chat", "gzip", gzipped(t, chatBody("key "+fakeAWS)))

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if n := len(up.seen()); n != 0 {
		t.Errorf("upstream saw %d requests, want 0", n)
	}
}

func TestGzipEncodingIsMatchedCaseInsensitively(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)

	resp := postEncoded(t, gw+"/v1/chat", " GZip ", gzipped(t, chatBody("key "+fakeAWS)))

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestCleanGzipBodyIsForwardedDecompressed(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)
	plain := chatBody("hello")

	resp := postEncoded(t, gw+"/v1/chat", "gzip", gzipped(t, plain))

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	seen := up.seen()[0]
	if seen.Body != plain {
		t.Errorf("upstream body = %q, want the decompressed %q", seen.Body, plain)
	}
	if enc := seen.Header.Get("Content-Encoding"); enc != "" {
		t.Errorf("upstream Content-Encoding = %q, want none", enc)
	}
}

func TestGzipBodyIsRedacted(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeRedact, 0)

	resp := postEncoded(t, gw+"/v1/chat", "gzip", gzipped(t, chatBody("key "+fakeGitHub)))

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := up.seen()[0].Body
	if strings.Contains(body, fakeGitHub) || !strings.Contains(body, "[REDACTED:github_token]") {
		t.Errorf("upstream body was not redacted: %s", body)
	}
}

// A small gzip body can expand to gigabytes; the limit applies after
// decompression.
func TestGzipBombIsRejected(t *testing.T) {
	up := newUpstream(t)
	const limit = 2048
	gw, _ := newGateway(t, up, ModeBlock, limit)
	// 32x the limit once inflated, but small enough that any deflate
	// encoder keeps it far below the limit on the wire. A 1 MiB payload
	// landed right at the limit and depended on the Go version's
	// compressor (2092 bytes on Go 1.27).
	bomb := gzipped(t, `{"content":"`+strings.Repeat("a", 32*limit)+`"}`)
	if len(bomb) >= limit {
		t.Fatalf("test setup: compressed body is %d bytes, want under the %d byte limit", len(bomb), limit)
	}

	resp := postEncoded(t, gw+"/v1/chat", "gzip", bomb)

	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	if n := len(up.seen()); n != 0 {
		t.Errorf("upstream saw %d requests, want 0", n)
	}
}

func TestCorruptGzipIsRejected(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)

	resp := postEncoded(t, gw+"/v1/chat", "gzip", []byte(chatBody("not compressed")))

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if n := len(up.seen()); n != 0 {
		t.Errorf("upstream saw %d requests, want 0", n)
	}
}

func TestIdentityEncodingIsTreatedAsPlain(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGateway(t, up, ModeBlock, 0)

	resp := postEncoded(t, gw+"/v1/chat", "identity", []byte(chatBody("key "+fakeAWS)))

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestGunzipLimitIsExact(t *testing.T) {
	data := gzipped(t, "12345")
	if out, err := gunzip(data, 5); err != nil || string(out) != "12345" {
		t.Errorf("gunzip at the limit = %q, %v; want the data", out, err)
	}
	if _, err := gunzip(data, 4); !errors.Is(err, errDecompressedTooLarge) {
		t.Errorf("gunzip over the limit error = %v, want errDecompressedTooLarge", err)
	}
}
