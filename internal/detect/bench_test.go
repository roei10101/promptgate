package detect

import (
	"strings"
	"testing"
)

// benchPrompt builds a prompt of roughly n bytes that looks like a real
// chat request: mostly prose and code, with a credential and an e-mail
// address near the end, where they cost the most to find.
func benchPrompt(n int, withSecrets bool) string {
	const filler = "Please review this handler and explain why the retry loop " +
		"never backs off. func handle(w http.ResponseWriter, r *http.Request) " +
		"{ for i := 0; i < 3; i++ { if err := call(r.Context()); err == nil " +
		"{ return } } } Order 4711, ticket 20261213, build 1.24.7.\n"
	var b strings.Builder
	b.Grow(n + 256)
	for b.Len() < n {
		b.WriteString(filler)
	}
	if withSecrets {
		b.WriteString("export AWS_ACCESS_KEY_ID=" + fakeAWS + "\n")
		b.WriteString("token: " + fakeGitHub + " contact dana@example.com\n")
	}
	return b.String()
}

func BenchmarkScan(b *testing.B) {
	all := append(Secrets(), PII()...)
	cases := []struct {
		name      string
		size      int
		secrets   bool
		detectors []Detector
	}{
		{"clean/1KB/secrets", 1 << 10, false, Secrets()},
		{"clean/64KB/secrets", 64 << 10, false, Secrets()},
		{"dirty/64KB/secrets", 64 << 10, true, Secrets()},
		{"clean/64KB/secrets+pii", 64 << 10, false, all},
		{"dirty/64KB/secrets+pii", 64 << 10, true, all},
	}
	for _, c := range cases {
		s := benchPrompt(c.size, c.secrets)
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(s)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = Scan(s, c.detectors)
			}
		})
	}
}

func BenchmarkRedact(b *testing.B) {
	s := benchPrompt(64<<10, true)
	findings := Scan(s, append(Secrets(), PII()...))
	if len(findings) == 0 {
		b.Fatal("benchmark prompt produced no findings")
	}
	b.SetBytes(int64(len(s)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Redact(s, findings)
	}
}
