package budget

import (
	"math"
	"sync"
	"testing"
	"time"
)

// newBudget returns a budget whose clock the test controls.
func newBudget(t *testing.T, limits Limits, now *time.Time) *Budget {
	t.Helper()
	b, err := New(limits)
	if err != nil {
		t.Fatal(err)
	}
	b.used.now = func() time.Time { return *now }
	return b
}

func wantTake(t *testing.T, b *Budget, client string, want Exhausted) {
	t.Helper()
	if got, _ := b.Take(client); got != want {
		t.Errorf("Take(%q) = %q, want %q", client, got, want)
	}
}

func TestRequestBudget(t *testing.T) {
	now := time.Date(2026, 12, 31, 22, 30, 0, 0, time.UTC)
	b := newBudget(t, Limits{Requests: 2}, &now)

	wantTake(t, b, "billing", None)
	wantTake(t, b, "billing", None)
	over, wait := b.Take("billing")
	if over != Requests || wait != 90*time.Minute {
		t.Errorf("Take = %q, %v, want %q, 1h30m", over, wait, Requests)
	}
	wantTake(t, b, "search", None)

	now = now.Add(wait)
	wantTake(t, b, "billing", None)
}

func TestTokenBudget(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	b := newBudget(t, Limits{Tokens: 100}, &now)

	b.AddTokens("billing", 99)
	b.AddTokens("billing", -50) // must not give anything back
	wantTake(t, b, "billing", None)
	b.AddTokens("billing", 1)
	wantTake(t, b, "billing", Tokens)
	wantTake(t, b, "search", None)

	// A request that ends after midnight counts for the new day only.
	now = now.Add(24 * time.Hour)
	b.AddTokens("billing", 60)
	wantTake(t, b, "billing", None)

	b.AddTokens("billing", math.MaxInt64)
	wantTake(t, b, "billing", Tokens)
}

func TestTheDayIsUTC(t *testing.T) {
	// 01:00 on January 1 in Jerusalem is still December 31 in UTC.
	now := time.Date(2027, 1, 1, 1, 0, 0, 0, time.FixedZone("IST", 2*60*60))
	b := newBudget(t, Limits{Requests: 1}, &now)
	wantTake(t, b, "billing", None)
	if _, wait := b.Take("billing"); wait != time.Hour {
		t.Errorf("wait = %v, want 1h", wait)
	}
}

func TestClockSetBackDoesNotRefill(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 10, 0, 0, time.UTC)
	b := newBudget(t, Limits{Requests: 1}, &now)
	wantTake(t, b, "billing", None)
	now = now.Add(-20 * time.Minute)
	wantTake(t, b, "billing", Requests)
}

func TestContinueFrom(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	before := newBudget(t, Limits{Requests: 1}, &now)
	wantTake(t, before, "billing", None)

	after := newBudget(t, Limits{Requests: 2, Tokens: 10}, &now)
	after.ContinueFrom(before)
	wantTake(t, after, "billing", None)
	wantTake(t, after, "billing", Requests)

	// A stream that started under the old limits is still charged.
	before.AddTokens("search", 10)
	wantTake(t, after, "search", Tokens)

	after.ContinueFrom(nil)
	wantTake(t, after, "search", Tokens)
	(*Budget)(nil).ContinueFrom(after)
}

func TestConcurrentUse(t *testing.T) {
	b, err := New(Limits{Requests: 50})
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allowed int
	)
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			over, _ := b.Take("billing")
			b.AddTokens("billing", 1)
			if over == None {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != 50 {
		t.Errorf("%d requests allowed, want 50", allowed)
	}
}

func TestNewRejectsBadLimits(t *testing.T) {
	for _, limits := range []Limits{{}, {Requests: -1}, {Requests: 1, Tokens: -1}} {
		if _, err := New(limits); err == nil {
			t.Errorf("New(%+v) succeeded, want an error", limits)
		}
	}
}
