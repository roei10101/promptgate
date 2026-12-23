package tlscert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newPair returns a self-signed certificate for name and its key, as PEM.
func newPair(t *testing.T, name string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// files holds the two paths and a modification time that moves forward with
// every write, so the tests do not depend on file system time resolution.
type files struct {
	cert, key string
	modified  time.Time
}

func newFiles(t *testing.T) *files {
	dir := t.TempDir()
	return &files{
		cert:     filepath.Join(dir, "tls.crt"),
		key:      filepath.Join(dir, "tls.key"),
		modified: time.Now().Add(-time.Hour),
	}
}

func (f *files) write(t *testing.T, path string, data []byte) {
	t.Helper()
	f.modified = f.modified.Add(time.Minute)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, f.modified, f.modified); err != nil {
		t.Fatal(err)
	}
}

// served returns the common name of the certificate a handshake would get.
func served(t *testing.T, config *tls.Config) string {
	t.Helper()
	cert, err := config.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	return cert.Leaf.Subject.CommonName
}

func TestRenewalIsPickedUp(t *testing.T) {
	f := newFiles(t)
	oldCert, oldKey := newPair(t, "old")
	f.write(t, f.cert, oldCert)
	f.write(t, f.key, oldKey)

	source, err := Load(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	source.now = func() time.Time { return now }
	source.checked = now
	var log bytes.Buffer
	config := source.Config(slog.New(slog.NewTextHandler(&log, nil)))

	newCert, newKey := newPair(t, "new")
	f.write(t, f.cert, newCert)
	if got := served(t, config); got != "old" {
		t.Errorf("before the check interval: served %q, want old", got)
	}

	// Only the certificate has been replaced so far.
	now = now.Add(checkInterval)
	if got := served(t, config); got != "old" {
		t.Errorf("with mismatched files: served %q, want old", got)
	}
	if !strings.Contains(log.String(), "keeping the previous one") {
		t.Errorf("failed reload was not logged: %q", log.String())
	}

	f.write(t, f.key, newKey)
	now = now.Add(checkInterval)
	if got := served(t, config); got != "new" {
		t.Errorf("after the renewal: served %q, want new", got)
	}
	if !strings.Contains(log.String(), "TLS certificate reloaded") {
		t.Errorf("reload was not logged: %q", log.String())
	}
}

func TestUnchangedFilesAreNotReloaded(t *testing.T) {
	f := newFiles(t)
	cert, key := newPair(t, "same")
	f.write(t, f.cert, cert)
	f.write(t, f.key, key)
	source, err := Load(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(checkInterval)
	source.now = func() time.Time { return now }

	before := source.cert
	after, err := source.certificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Error("certificate was loaded again although the files did not change")
	}
}

func TestMissingFilesKeepTheCertificate(t *testing.T) {
	f := newFiles(t)
	cert, key := newPair(t, "kept")
	f.write(t, f.cert, cert)
	f.write(t, f.key, key)
	source, err := Load(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(checkInterval)
	source.now = func() time.Time { return now }
	if err := os.Remove(f.key); err != nil {
		t.Fatal(err)
	}
	if got := served(t, source.Config(slog.New(slog.DiscardHandler))); got != "kept" {
		t.Errorf("served %q, want kept", got)
	}
}

func TestLoadRejectsMismatchedFiles(t *testing.T) {
	f := newFiles(t)
	cert, _ := newPair(t, "a")
	_, otherKey := newPair(t, "b")
	f.write(t, f.cert, cert)
	if _, err := Load(f.cert, f.key); err == nil || !strings.Contains(err.Error(), "read TLS key") {
		t.Errorf("missing key: error = %v", err)
	}
	f.write(t, f.key, otherKey)
	if _, err := Load(f.cert, f.key); err == nil || !strings.Contains(err.Error(), "load TLS certificate") {
		t.Errorf("mismatched key: error = %v", err)
	}
}
