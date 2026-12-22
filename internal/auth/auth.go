// Package auth holds the gateway's own API keys: the ones clients use to
// reach the gateway, as opposed to the provider credential behind it.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// keyPrefix marks a gateway key, so that one that leaks is easy to
// recognize and is not mistaken for a provider key.
const keyPrefix = "pgk_"

// keyBytes is the amount of randomness in a generated key.
const keyBytes = 32

// maxNameLen bounds client names, which end up in every access log line.
const maxNameLen = 64

// NewKey returns a random gateway key.
func NewKey() string {
	b := make([]byte, keyBytes)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return keyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// Entry returns the line that goes into the client keys file for key: the
// client's name and the SHA-256 of the key.
//
// A plain hash is enough here, unlike for passwords: generated keys carry
// 256 random bits, so there is no dictionary to try against a stolen file,
// and a slow hash would be paid on every request.
func Entry(name, key string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(key))
	return name + ":" + hex.EncodeToString(sum[:]), nil
}

// Keys maps key hashes to client names. The keys themselves are not kept.
type Keys struct {
	clients map[[sha256.Size]byte]string
}

// Parse reads a client keys file: one "name:sha256-hex" entry per line.
// Blank lines and lines starting with # are skipped. A name may appear more
// than once, so that a client can move to a new key before the old one is
// removed. A file without any entry is an error, because it would lock out
// every client.
func Parse(r io.Reader) (*Keys, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	keys := &Keys{clients: make(map[[sha256.Size]byte]string)}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := keys.add(line); err != nil {
			// The line is not quoted: it may hold a key pasted by mistake.
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	if len(keys.clients) == 0 {
		return nil, errors.New("no client keys found")
	}
	return keys, nil
}

func (k *Keys) add(entry string) error {
	name, digest, found := strings.Cut(entry, ":")
	if !found {
		return errors.New("want name:sha256-hex")
	}
	if err := checkName(name); err != nil {
		return err
	}
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != sha256.Size {
		return fmt.Errorf("want the SHA-256 of the key as %d hex digits after the name", 2*sha256.Size)
	}
	sum := [sha256.Size]byte(raw)
	if other, dup := k.clients[sum]; dup {
		return fmt.Errorf("client %s has the same key as %s", name, other)
	}
	k.clients[sum] = name
	return nil
}

// Client returns the name of the client that key belongs to.
//
// The lookup compares hashes, not keys, so its timing says nothing useful
// about a valid key.
func (k *Keys) Client(key string) (name string, ok bool) {
	name, ok = k.clients[sha256.Sum256([]byte(key))]
	return name, ok
}

// Len returns the number of keys. It is 0 for a nil set.
func (k *Keys) Len() int {
	if k == nil {
		return 0
	}
	return len(k.clients)
}

// checkName keeps names to characters that are safe in logs and in the file
// format itself. The offending name is not repeated, in case it is a key.
func checkName(name string) error {
	if name == "" || len(name) > maxNameLen {
		return fmt.Errorf("client name must be 1 to %d characters", maxNameLen)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return errors.New("client name may only contain letters, digits, '-', '_' and '.'")
		}
	}
	return nil
}
