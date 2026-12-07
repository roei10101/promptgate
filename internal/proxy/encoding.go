package proxy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"
)

var (
	errDecompressedTooLarge = errors.New("decompressed body exceeds the limit")
	errBadGzip              = errors.New("request body is not valid gzip")
)

// contentEncoding returns the request's Content-Encoding, lower-cased, with
// "identity" reported as no encoding.
func contentEncoding(h http.Header) string {
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	if enc == "identity" {
		return ""
	}
	return enc
}

// gunzip decompresses body, refusing to produce more than limit bytes. The
// limit applies to the decompressed size, so a small "zip bomb" cannot make
// the gateway allocate gigabytes.
func gunzip(body []byte, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, errBadGzip
	}
	defer zr.Close()

	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, errBadGzip
	}
	if int64(len(out)) > limit {
		return nil, errDecompressedTooLarge
	}
	return out, nil
}
