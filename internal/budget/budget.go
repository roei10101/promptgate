// Package budget limits how much each client may use in a day.
package budget

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

// Limits are what one client may use in a day (UTC). Zero means no limit.
type Limits struct {
	Requests int64
	Tokens   int64
}

// Exhausted names the budget a client has used up.
type Exhausted string

const (
	// None means that the client is within its budgets.
	None Exhausted = ""
	// Requests means that the client has no requests left today.
	Requests Exhausted = "request"
	// Tokens means that the client has no tokens left today.
	Tokens Exhausted = "token"
)

// Budget enforces Limits per client.
type Budget struct {
	limits Limits
	used   *ledger
}

// ledger holds what every client has used on one day. It is separate from
// the limits so that new limits can go on counting where the old ones were.
type ledger struct {
	now func() time.Time

	mu      sync.Mutex
	day     time.Time
	clients map[string]Limits
}

// New returns a budget that nobody has used anything of yet.
func New(limits Limits) (*Budget, error) {
	if limits.Requests < 0 || limits.Tokens < 0 {
		return nil, fmt.Errorf("a daily budget cannot be negative, got %d requests and %d tokens", limits.Requests, limits.Tokens)
	}
	if limits == (Limits{}) {
		return nil, errors.New("a daily budget needs a limit for requests or tokens")
	}
	return &Budget{limits: limits, used: &ledger{now: time.Now, clients: make(map[string]Limits)}}, nil
}

// ContinueFrom makes b count on from what clients have used of previous, and
// both share the count from then on: a request that began under previous is
// still charged. Either may be nil. It must be called before b is in use.
func (b *Budget) ContinueFrom(previous *Budget) {
	if b != nil && previous != nil {
		b.used = previous.used
	}
}

// Take counts a request of client. If a budget is used up it names that one
// instead, and tells how long it is until the next day begins.
//
// The tokens of a request are only known afterwards, so the request that goes
// over the token budget, and those running next to it, are still let through.
//
// One entry is kept per client: client must come from a bounded set such as
// the client keys file, not from request data.
func (b *Budget) Take(client string) (over Exhausted, retryAfter time.Duration) {
	l := b.used
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.startDay()
	used := l.clients[client]
	switch {
	case b.limits.Requests > 0 && used.Requests >= b.limits.Requests:
		over = Requests
	case b.limits.Tokens > 0 && used.Tokens >= b.limits.Tokens:
		over = Tokens
	default:
		used.Requests++
		l.clients[client] = used
		return None, 0
	}
	return over, l.day.AddDate(0, 0, 1).Sub(now)
}

// AddTokens charges tokens to client, on the day they are reported.
func (b *Budget) AddTokens(client string, tokens int64) {
	if tokens <= 0 {
		return
	}
	l := b.used
	l.mu.Lock()
	defer l.mu.Unlock()

	l.startDay()
	used := l.clients[client]
	if used.Tokens > math.MaxInt64-tokens {
		used.Tokens = math.MaxInt64
	} else {
		used.Tokens += tokens
	}
	l.clients[client] = used
}

// startDay forgets the usage of an earlier day and returns the current time.
// A clock that is set back does not start a new day, which would hand out
// the budget again.
func (l *ledger) startDay() time.Time {
	now := l.now().UTC()
	if day := now.Truncate(24 * time.Hour); day.After(l.day) {
		l.day = day
		clear(l.clients)
	}
	return now
}
