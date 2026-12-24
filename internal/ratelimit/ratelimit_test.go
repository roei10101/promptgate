package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newTestLimiter returns a limiter on a clock that only moves when the test
// calls advance.
func newTestLimiter(t *testing.T, perMinute, burst int) (l *Limiter, advance func(time.Duration)) {
	t.Helper()
	l, err := New(perMinute, burst)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	return l, func(d time.Duration) { now = now.Add(d) }
}

// allowed counts how many of n requests in a row from client a get through.
func allowed(l *Limiter, n int) int {
	count := 0
	for range n {
		if ok, _ := l.Allow("a"); ok {
			count++
		}
	}
	return count
}

func TestBurstThenSteadyRate(t *testing.T) {
	l, advance := newTestLimiter(t, 60, 5)
	if got := allowed(l, 20); got != 5 {
		t.Errorf("at once: %d allowed, want the burst of 5", got)
	}
	advance(3 * time.Second)
	if got := allowed(l, 20); got != 3 {
		t.Errorf("after 3s: %d allowed, want 3", got)
	}
	advance(time.Hour)
	if got := allowed(l, 20); got != 5 {
		t.Errorf("after an idle hour: %d allowed, want no more than the burst", got)
	}
}

func TestRetryAfterIsExact(t *testing.T) {
	// 7 a minute does not divide evenly into nanoseconds.
	for _, perMinute := range []int{1, 7, 60, 1000} {
		l, advance := newTestLimiter(t, perMinute, 2)
		allowed(l, 2)
		ok, wait := l.Allow("a")
		if ok || wait <= 0 {
			t.Fatalf("%d/min: Allow = %v, %v, want a refusal with a wait", perMinute, ok, wait)
		}
		advance(wait - 1)
		if ok, _ = l.Allow("a"); ok {
			t.Errorf("%d/min: allowed before the wait was over", perMinute)
		}
		advance(1)
		if ok, _ = l.Allow("a"); !ok {
			t.Errorf("%d/min: refused after waiting %v", perMinute, wait)
		}
	}
}

func TestClientsDoNotShareABucket(t *testing.T) {
	l, _ := newTestLimiter(t, 1, 1)
	allowed(l, 5)
	if ok, _ := l.Allow("b"); !ok {
		t.Error("b was refused because of a's requests")
	}
}

func TestConcurrentRequestsStayWithinTheBurst(t *testing.T) {
	l, _ := newTestLimiter(t, 60, 10)
	var (
		wg    sync.WaitGroup
		count atomic.Int64
	)
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.Allow("a"); ok {
				count.Add(1)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 10 {
		t.Errorf("%d allowed, want 10", count.Load())
	}
}

func TestNewRejectsOutOfRangeValues(t *testing.T) {
	for _, c := range [][2]int{{0, 1}, {-1, 1}, {Max + 1, 1}, {1, 0}, {1, Max + 1}} {
		if _, err := New(c[0], c[1]); err == nil {
			t.Errorf("New(%d, %d) succeeded", c[0], c[1])
		}
	}
	// The slowest rate with the largest burst must not overflow.
	l, _ := newTestLimiter(t, 1, Max)
	if ok, _ := l.Allow("a"); !ok {
		t.Error("first request refused at the limits")
	}
}

func TestSameLimits(t *testing.T) {
	limiter := func(perMinute, burst int) *Limiter {
		l, _ := newTestLimiter(t, perMinute, burst)
		return l
	}
	tests := []struct {
		name string
		a, b *Limiter
		want bool
	}{
		{"equal", limiter(60, 5), limiter(60, 5), true},
		{"other rate", limiter(60, 5), limiter(30, 5), false},
		{"other burst", limiter(60, 5), limiter(60, 6), false},
		{"limit turned off", limiter(60, 5), nil, false},
		{"limit turned on", nil, limiter(60, 5), false},
		{"both off", nil, nil, true},
	}
	for _, tt := range tests {
		if got := tt.a.SameLimits(tt.b); got != tt.want {
			t.Errorf("%s: SameLimits = %v, want %v", tt.name, got, tt.want)
		}
	}
}
