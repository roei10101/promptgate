package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

// RequestIDHeader carries the ID that ties a request to its log lines and
// error responses. The gateway forwards it upstream and echoes it back.
const RequestIDHeader = "X-Request-Id"

// maxRequestIDLen bounds a client-supplied ID so it cannot bloat log lines.
const maxRequestIDLen = 128

type requestIDKey struct{}

// RequestID returns the ID the gateway assigned to the request in ctx, or ""
// when there is none.
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// withRequestID returns r with a request ID in its context and header.
//
// A well-formed ID sent by the client is kept, so a request can be followed
// through several services; anything else is replaced with a fresh random
// ID, because the value ends up in log lines and must not be able to forge
// or break them.
func withRequestID(r *http.Request) (*http.Request, string) {
	id := r.Header.Get(RequestIDHeader)
	if !validRequestID(id) {
		id = newRequestID()
	}
	r = r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id))
	r.Header.Set(RequestIDHeader, id)
	return r, id
}

// validRequestID accepts 1 to maxRequestIDLen characters from a conservative
// set that covers UUIDs, ULIDs and the IDs of common tracing systems.
func validRequestID(id string) bool {
	if id == "" || len(id) > maxRequestIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == ':':
		default:
			return false
		}
	}
	return true
}

// newRequestID returns 128 random bits as 32 hex characters.
func newRequestID() string {
	var b [16]byte
	// crypto/rand.Read never returns an error on supported platforms.
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
