package audit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// ErrUnknownHead means that an intact chain lacks the hash it should hold.
var ErrUnknownHead = errors.New("the expected hash is not in the chain: records were cut off or the log was rewritten")

// Verify reads a whole log and checks every hash and link in it. It returns
// the number of records and the hash of the last one.
//
// expect, unless empty, is a hash noted earlier that must be in the chain.
// This is what tells a complete log from one that was cut short or computed
// again. It need not be the last hash, since records may have been added.
func Verify(r io.Reader, expect string) (records uint64, head string, err error) {
	head = noHash
	found := expect == "" || expect == head
	br := bufio.NewReader(r)
	for n := uint64(1); ; n++ {
		line, err := br.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(line) > 0 {
				return records, head, fmt.Errorf("line %d: the line is incomplete", n)
			}
			break
		}
		if err != nil {
			return records, head, err
		}
		rec, hash, err := unseal(bytes.TrimSuffix(line, []byte("\n")))
		if err != nil {
			return records, head, fmt.Errorf("line %d: %w", n, err)
		}
		if rec.Prev != head {
			return records, head, fmt.Errorf("line %d: the record does not follow the one before it", n)
		}
		if rec.Seq != n {
			return records, head, fmt.Errorf("line %d: the record has number %d", n, rec.Seq)
		}
		records, head = n, hash
		found = found || hash == expect
	}
	if !found {
		return records, head, ErrUnknownHead
	}
	return records, head, nil
}
