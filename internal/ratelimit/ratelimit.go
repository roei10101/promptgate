// Package ratelimit limits how many requests each client may send.
package ratelimit

import (
	"fmt"
	"sync"
	"time"
)

// Max is the largest accepted rate and burst. It is far above what a gateway
// in front of an LLM API sees, and keeps the arithmetic clear of overflow.
const Max = 1_000_000

// Limiter is a token bucket per client: each client may send burst requests
// at once and earns new ones at a steady rate.
//
// The bucket is kept as the time at which it will be full again (the generic
// cell rate algorithm) instead of as a fractional token count. That is one
// timestamp per client, exact integer arithmetic and no refill timer.
type Limiter struct {
	interval time.Duration // time to earn one request
	depth    time.Duration // time to earn a full burst
	now      func() time.Time

	mu     sync.Mutex
	fullAt map[string]time.Time
}

// New returns a limiter that allows perMinute requests a minute on average
// and up to burst at once.
func New(perMinute, burst int) (*Limiter, error) {
	if perMinute < 1 || perMinute > Max {
		return nil, fmt.Errorf("rate limit must be 1 to %d requests per minute, got %d", Max, perMinute)
	}
	if burst < 1 || burst > Max {
		return nil, fmt.Errorf("rate burst must be 1 to %d requests, got %d", Max, burst)
	}
	interval := time.Minute / time.Duration(perMinute)
	return &Limiter{
		interval: interval,
		depth:    time.Duration(burst) * interval,
		now:      time.Now,
		fullAt:   make(map[string]time.Time),
	}, nil
}

// SameLimits reports whether l and other enforce the same rate and burst.
// Either may be nil, which stands for no limit.
func (l *Limiter) SameLimits(other *Limiter) bool {
	if l == nil || other == nil {
		return l == other
	}
	return l.interval == other.interval && l.depth == other.depth
}

// Allow takes one request from client's bucket. When the bucket is empty it
// returns false and how long to wait for the next request; refused requests
// cost nothing, so a client that keeps retrying is not locked out.
//
// One entry is kept per client and never dropped: client must come from a
// bounded set such as the client keys file, not from request data.
func (l *Limiter) Allow(client string) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	fullAt := l.fullAt[client]
	if fullAt.Before(now) {
		fullAt = now
	}
	fullAt = fullAt.Add(l.interval)
	if wait := fullAt.Sub(now) - l.depth; wait > 0 {
		return false, wait
	}
	l.fullAt[client] = fullAt
	return true, 0
}
