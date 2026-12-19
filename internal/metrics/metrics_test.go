package metrics

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

func render(t *testing.T, r *Registry) string {
	t.Helper()
	var buf bytes.Buffer
	n, err := r.WriteTo(&buf)
	if err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if n != int64(buf.Len()) {
		t.Errorf("WriteTo reported %d bytes, wrote %d", n, buf.Len())
	}
	return buf.String()
}

func TestCounterVec(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("test_requests_total", "Requests seen.", "code", "action")
	c.Inc("200", "forwarded")
	c.Inc("403", "blocked")
	c.Add(2, "200", "forwarded")

	want := `# HELP test_requests_total Requests seen.
# TYPE test_requests_total counter
test_requests_total{code="200",action="forwarded"} 3
test_requests_total{code="403",action="blocked"} 1
`
	if got := render(t, r); got != want {
		t.Errorf("output:\n%s\nwant:\n%s", got, want)
	}
	if v := c.Value("200", "forwarded"); v != 3 {
		t.Errorf("Value = %v, want 3", v)
	}
	if v := c.Value("500", "none"); v != 0 {
		t.Errorf("Value of unseen series = %v, want 0", v)
	}
}

func TestUnlabelledCounterStartsAtZero(t *testing.T) {
	r := NewRegistry()
	r.NewCounterVec("test_errors_total", "Errors.")
	if got := render(t, r); !strings.HasSuffix(got, "\ntest_errors_total 0\n") {
		t.Errorf("unlabelled counter not written as 0:\n%s", got)
	}
}

func TestLabelValuesAreEscaped(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("test_total", "Help with a \\ and\na newline.", "v")
	c.Inc("a\"b\\c\nd")
	got := render(t, r)
	if !strings.Contains(got, `# HELP test_total Help with a \\ and\na newline.`) {
		t.Errorf("help not escaped:\n%s", got)
	}
	if !strings.Contains(got, `test_total{v="a\"b\\c\nd"} 1`) {
		t.Errorf("label value not escaped:\n%s", got)
	}
}

func TestHistogramVec(t *testing.T) {
	r := NewRegistry()
	h := r.NewHistogramVec("test_duration_seconds", "Durations.", []float64{0.1, 1}, "route")
	h.Observe(0.05, "a")
	h.Observe(0.1, "a") // a value on a bound counts in that bucket
	h.Observe(0.5, "a")
	h.Observe(3, "a")

	want := `# HELP test_duration_seconds Durations.
# TYPE test_duration_seconds histogram
test_duration_seconds_bucket{route="a",le="0.1"} 2
test_duration_seconds_bucket{route="a",le="1"} 3
test_duration_seconds_bucket{route="a",le="+Inf"} 4
test_duration_seconds_sum{route="a"} 3.65
test_duration_seconds_count{route="a"} 4
`
	if got := render(t, r); got != want {
		t.Errorf("output:\n%s\nwant:\n%s", got, want)
	}
}

func TestUnlabelledHistogram(t *testing.T) {
	r := NewRegistry()
	h := r.NewHistogramVec("test_seconds", "Durations.", []float64{1})
	h.Observe(2)
	got := render(t, r)
	for _, line := range []string{
		`test_seconds_bucket{le="1"} 0`,
		`test_seconds_bucket{le="+Inf"} 1`,
		`test_seconds_sum 2`,
		`test_seconds_count 1`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, got)
		}
	}
}

func TestRegistrationOrderIsKept(t *testing.T) {
	r := NewRegistry()
	r.NewCounterVec("b_total", "B.")
	r.NewCounterVec("a_total", "A.")
	got := render(t, r)
	if strings.Index(got, "b_total") > strings.Index(got, "a_total") {
		t.Errorf("metrics not in registration order:\n%s", got)
	}
}

func TestMisusePanics(t *testing.T) {
	cases := map[string]func(){
		"duplicate name": func() {
			r := NewRegistry()
			r.NewCounterVec("x_total", "X.")
			r.NewCounterVec("x_total", "X.")
		},
		"wrong label count": func() {
			NewRegistry().NewCounterVec("x_total", "X.", "a").Inc()
		},
		"negative add": func() {
			NewRegistry().NewCounterVec("x_total", "X.").Add(-1)
		},
		"unsorted buckets": func() {
			NewRegistry().NewHistogramVec("x_seconds", "X.", []float64{2, 1})
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			f()
		})
	}
}

func TestConcurrentUpdates(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("x_total", "X.", "k")
	h := r.NewHistogramVec("x_seconds", "X.", DefaultDurationBuckets, "k")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.Inc("a")
				h.Observe(0.01, "a")
				if j%100 == 0 {
					render(t, r)
				}
			}
		}()
	}
	wg.Wait()
	if v := c.Value("a"); v != 8000 {
		t.Errorf("counter = %v, want 8000", v)
	}
}
