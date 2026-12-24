// Package audit keeps a tamper-evident record of what the gateway decided.
//
// The log is a file with one JSON object per line. Each record holds the
// hash of the one before it, so editing, removing or reordering records
// breaks the chain from that point on. A record's own hash is the SHA-256 of
// its line without the "hash" member, which is always the last one:
//
//	{"seq":2,"time":"…","prev":"<hash of record 1>",…,"hash":"<hash>"}
//
// The chain alone does not stop someone who can write the file from cutting
// off its end or computing all of it again. That shows when a hash noted
// elsewhere is no longer in the chain; see Verify.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Event is one request and what the gateway did with it. It names detectors,
// never the text they matched.
type Event struct {
	RequestID string `json:"request_id"`
	Client    string `json:"client,omitempty"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	// Action is what the gateway did, "none" when it did not intervene.
	Action string `json:"action"`
	// Error is the type of the error the gateway answered with, if any.
	Error     string   `json:"error,omitempty"`
	Detectors []string `json:"detectors,omitempty"`
	Findings  int      `json:"findings,omitempty"`
	// CanaryLeak is set when the response held a system-prompt canary.
	CanaryLeak bool `json:"canary_leak,omitempty"`
}

// record is a line of the log without its hash.
type record struct {
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	Prev string    `json:"prev"`
	Event
}

// noHash is the previous hash of the first record.
var noHash = strings.Repeat("0", sha256.Size*2)

const (
	hashPrefix = `,"hash":"`
	hashSuffix = `"}`
	hashLen    = len(hashPrefix) + sha256.Size*2 + len(hashSuffix)
)

// seal marshals r and returns its line, newline included, and its hash.
func seal(r record) (line []byte, hash string, err error) {
	body, err := json.Marshal(r)
	if err != nil {
		return nil, "", err
	}
	hash = sum(body)
	body = append(body[:len(body)-1], hashPrefix+hash+hashSuffix+"\n"...)
	return body, hash, nil
}

// unseal checks a line, without its newline, against its own hash.
func unseal(line []byte) (r record, hash string, err error) {
	split := len(line) - hashLen
	if split < 1 || !bytes.HasPrefix(line[split:], []byte(hashPrefix)) || !bytes.HasSuffix(line, []byte(hashSuffix)) {
		return record{}, "", errors.New("not an audit record")
	}
	hash = string(line[split+len(hashPrefix) : len(line)-len(hashSuffix)])
	body := append(bytes.Clone(line[:split]), '}')
	if sum(body) != hash {
		return record{}, "", errors.New("the record does not match its hash")
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return record{}, "", fmt.Errorf("not an audit record: %w", err)
	}
	return r, hash, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Log appends records to a file. It is safe for concurrent use, but a file
// must belong to one Log: two writers would each continue the chain on their
// own and break it.
type Log struct {
	mu     sync.Mutex
	f      *os.File
	size   int64 // of the whole records in the file
	seq    uint64
	head   string
	broken error // set when the file can no longer be continued
	now    func() time.Time
}

// Open opens the log at path to continue its chain, creating it if needed.
//
// Only the last record is checked, so that a long log does not delay the
// start. dropped is the size of an unfinished line that was removed from the
// end, which a crash or a full disk can leave behind.
func Open(path string) (l *Log, dropped int64, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // G304: path comes from the operator
	if err != nil {
		return nil, 0, fmt.Errorf("open audit log: %w", err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("open audit log: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("audit log %s is not a regular file", path)
	}

	last, end, err := lastLine(f, info.Size())
	if err != nil {
		return nil, 0, fmt.Errorf("read audit log: %w", err)
	}
	l = &Log{f: f, size: end, head: noHash, now: time.Now}
	if end > 0 {
		r, hash, err := unseal(last)
		if err != nil {
			return nil, 0, fmt.Errorf("cannot continue audit log %s: last line: %w", path, err)
		}
		l.seq, l.head = r.Seq, hash
	}
	if dropped = info.Size() - end; dropped > 0 {
		if end == 0 {
			// Not one whole line: more likely some other file than a log.
			return nil, 0, fmt.Errorf("cannot continue audit log %s: it holds no complete record", path)
		}
		if err := f.Truncate(end); err != nil {
			return nil, 0, fmt.Errorf("remove the unfinished last line of the audit log: %w", err)
		}
	}
	return l, dropped, nil
}

// lastLine returns the last line of f that ends in a newline, without it, and
// the offset where that line ends. It reads backwards from size.
func lastLine(f io.ReaderAt, size int64) (line []byte, end int64, err error) {
	for window := int64(4 << 10); ; window *= 2 {
		start := max(size-window, 0)
		buf := make([]byte, size-start)
		if _, err := f.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
			return nil, 0, err
		}
		if nl := bytes.LastIndexByte(buf, '\n'); nl >= 0 {
			if before := bytes.LastIndexByte(buf[:nl], '\n'); before >= 0 || start == 0 {
				return buf[before+1 : nl], start + int64(nl) + 1, nil
			}
		}
		if start == 0 {
			return nil, 0, nil
		}
	}
}

// Append writes e as the next record. When it fails, the chain in the file is
// still whole and the next call tries again, unless the file could not be
// restored; then every later call fails too.
func (l *Log) Append(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return l.broken
	}
	line, hash, err := seal(record{Seq: l.seq + 1, Time: l.now().UTC(), Prev: l.head, Event: e})
	if err != nil {
		return err
	}
	if _, err := l.f.Write(line); err != nil {
		// Part of the line may be in the file, on a full disk for example.
		if terr := l.f.Truncate(l.size); terr != nil {
			l.broken = fmt.Errorf("audit log is unusable after a failed write: %w", errors.Join(err, terr))
			return l.broken
		}
		return err
	}
	l.size += int64(len(line))
	l.seq++
	l.head = hash
	return nil
}

// Head returns the number of the last record and its hash.
func (l *Log) Head() (seq uint64, hash string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.head
}

// Close flushes the log to disk and closes it.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.f.Sync(), l.f.Close())
}
