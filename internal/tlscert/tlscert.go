// Package tlscert serves a TLS certificate from files and picks up renewals
// without a restart.
package tlscert

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// checkInterval is the least time between two looks at the files. Renewed
// certificates overlap with the old ones by days, so a short delay is fine.
const checkInterval = 10 * time.Second

// Source is a certificate and its private key in PEM files.
//
// The files are checked during handshakes instead of being watched: polling
// needs no goroutine and also works for the symbolic links that Kubernetes
// swaps when a mounted secret changes.
type Source struct {
	certFile, keyFile string
	now               func() time.Time

	mu      sync.Mutex
	logger  *slog.Logger
	cert    *tls.Certificate
	version version
	checked time.Time
}

// version identifies the contents of the two files without reading them.
type version struct {
	certTime, keyTime time.Time
	certSize, keySize int64
}

// Load reads the certificate chain in certFile and the key in keyFile, and
// fails if they do not belong together.
func Load(certFile, keyFile string) (*Source, error) {
	s := &Source{
		certFile: certFile,
		keyFile:  keyFile,
		now:      time.Now,
		logger:   slog.New(slog.DiscardHandler),
	}
	if err := s.reload(); err != nil {
		return nil, err
	}
	s.checked = s.now()
	return s, nil
}

// Config returns a server configuration that presents the certificate.
// Renewals, and failures to load one, are logged to logger.
func (s *Source) Config(logger *slog.Logger) *tls.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logger = logger
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: s.certificate,
	}
}

// certificate returns the current certificate, after loading a renewed one
// if the files changed. When that fails the previous certificate stays in
// use and the files are tried again later: a renewal that replaces the two
// files one after the other leaves them mismatched for a moment.
func (s *Source) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	if now.Sub(s.checked) < checkInterval {
		return s.cert, nil
	}
	s.checked = now
	if v, err := s.stat(); err == nil && v == s.version {
		return s.cert, nil
	}
	if err := s.reload(); err != nil {
		s.logger.Warn("cannot load the renewed TLS certificate, keeping the previous one", "error", err.Error())
		return s.cert, nil
	}
	s.logger.Info("TLS certificate reloaded", "not_after", s.cert.Leaf.NotAfter)
	return s.cert, nil
}

// reload reads both files. The version is taken before the contents, so a
// change in between is noticed at the next check.
func (s *Source) reload() error {
	v, err := s.stat()
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}
	s.cert, s.version = &cert, v
	return nil
}

func (s *Source) stat() (version, error) {
	cert, err := os.Stat(s.certFile)
	if err != nil {
		return version{}, fmt.Errorf("read TLS certificate: %w", err)
	}
	key, err := os.Stat(s.keyFile)
	if err != nil {
		return version{}, fmt.Errorf("read TLS key: %w", err)
	}
	return version{
		certTime: cert.ModTime(), certSize: cert.Size(),
		keyTime: key.ModTime(), keySize: key.Size(),
	}, nil
}
