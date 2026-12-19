// Package metrics keeps counters and histograms in memory and writes them in
// the Prometheus text exposition format (version 0.0.4).
//
// It covers only what the gateway needs: counters and histograms with a
// fixed set of label names. Writing the format by hand keeps promptgate free
// of third-party dependencies.
package metrics

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ContentType is the media type of the output of Registry.WriteTo.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// metric is one family: a name, its help text and one series per label set.
type metric interface {
	write(w *bufio.Writer)
}

// Registry holds metric families and writes them in registration order.
type Registry struct {
	mu      sync.Mutex
	names   map[string]bool
	metrics []metric
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{names: make(map[string]bool)}
}

func (r *Registry) register(name string, m metric) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.names[name] {
		panic("metrics: duplicate metric " + name)
	}
	r.names[name] = true
	r.metrics = append(r.metrics, m)
}

// WriteTo writes every metric in the text exposition format.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	ms := append([]metric(nil), r.metrics...)
	r.mu.Unlock()

	cw := &countingWriter{w: w}
	bw := bufio.NewWriter(cw)
	for _, m := range ms {
		m.write(bw)
	}
	err := bw.Flush()
	return cw.n, err
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// CounterVec is a counter family partitioned by label values.
type CounterVec struct {
	name, help string
	labels     []string

	mu     sync.Mutex
	series map[string]*counterSeries
}

type counterSeries struct {
	values []string
	value  float64
}

// NewCounterVec registers a counter. labels may be empty for a single
// unlabelled series.
func (r *Registry) NewCounterVec(name, help string, labels ...string) *CounterVec {
	c := &CounterVec{name: name, help: help, labels: labels, series: make(map[string]*counterSeries)}
	r.register(name, c)
	return c
}

// Add increases the series for values by delta, which must not be negative.
func (c *CounterVec) Add(delta float64, values ...string) {
	if delta < 0 {
		panic("metrics: counter " + c.name + " cannot decrease")
	}
	checkArity(c.name, c.labels, values)
	key := seriesKey(values)
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.series[key]
	if !ok {
		s = &counterSeries{values: append([]string(nil), values...)}
		c.series[key] = s
	}
	s.value += delta
}

// Inc adds one to the series for values.
func (c *CounterVec) Inc(values ...string) { c.Add(1, values...) }

// Value returns the current value of the series for values, or 0.
func (c *CounterVec) Value(values ...string) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.series[seriesKey(values)]; ok {
		return s.value
	}
	return 0
}

func (c *CounterVec) write(w *bufio.Writer) {
	writeHeader(w, c.name, c.help, "counter")
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.labels) == 0 && len(c.series) == 0 {
		// An unlabelled counter exists from the start, so rate() works
		// from the first scrape.
		fmt.Fprintf(w, "%s 0\n", c.name)
		return
	}
	for _, key := range sortedKeys(c.series) {
		s := c.series[key]
		fmt.Fprintf(w, "%s%s %s\n", c.name, labelString(c.labels, s.values, "", ""), formatFloat(s.value))
	}
}

// HistogramVec is a histogram family partitioned by label values.
type HistogramVec struct {
	name, help string
	labels     []string
	buckets    []float64

	mu     sync.Mutex
	series map[string]*histogramSeries
}

type histogramSeries struct {
	values []string
	counts []uint64 // per bucket, not cumulative; last entry is +Inf
	sum    float64
	count  uint64
}

// DefaultDurationBuckets suit request latencies in seconds, from 5 ms up to
// the minute a long streamed completion can take.
var DefaultDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

// NewHistogramVec registers a histogram with the given upper bounds, which
// must be sorted in increasing order. The +Inf bucket is added implicitly.
func (r *Registry) NewHistogramVec(name, help string, buckets []float64, labels ...string) *HistogramVec {
	if !sort.Float64sAreSorted(buckets) {
		panic("metrics: buckets of " + name + " are not sorted")
	}
	h := &HistogramVec{
		name: name, help: help, labels: labels,
		buckets: append([]float64(nil), buckets...),
		series:  make(map[string]*histogramSeries),
	}
	r.register(name, h)
	return h
}

// Observe records one value in the series for values.
func (h *HistogramVec) Observe(v float64, values ...string) {
	checkArity(h.name, h.labels, values)
	key := seriesKey(values)
	i := sort.SearchFloat64s(h.buckets, v) // first bucket with bound >= v
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.series[key]
	if !ok {
		s = &histogramSeries{values: append([]string(nil), values...), counts: make([]uint64, len(h.buckets)+1)}
		h.series[key] = s
	}
	s.counts[i]++
	s.sum += v
	s.count++
}

func (h *HistogramVec) write(w *bufio.Writer) {
	writeHeader(w, h.name, h.help, "histogram")
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, key := range sortedKeys(h.series) {
		s := h.series[key]
		var cum uint64
		for i, bound := range h.buckets {
			cum += s.counts[i]
			fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, labelString(h.labels, s.values, "le", formatFloat(bound)), cum)
		}
		fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, labelString(h.labels, s.values, "le", "+Inf"), s.count)
		fmt.Fprintf(w, "%s_sum%s %s\n", h.name, labelString(h.labels, s.values, "", ""), formatFloat(s.sum))
		fmt.Fprintf(w, "%s_count%s %d\n", h.name, labelString(h.labels, s.values, "", ""), s.count)
	}
}

func checkArity(name string, labels, values []string) {
	if len(labels) != len(values) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", name, len(labels), len(values)))
	}
}

// seriesKey joins label values with a byte that cannot appear in valid
// UTF-8, so distinct value lists never share a key.
func seriesKey(values []string) string { return strings.Join(values, "\xff") }

func sortedKeys[T any](m map[string]T) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func writeHeader(w *bufio.Writer, name, help, kind string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, escapeHelp(help), name, kind)
}

// labelString renders {a="x",b="y"}, with an optional extra label (le for
// histogram buckets) at the end. It returns "" when there are no labels.
func labelString(names, values []string, extraName, extraValue string) string {
	if len(names) == 0 && extraName == "" {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n)
		b.WriteString(`="`)
		b.WriteString(escapeLabel(values[i]))
		b.WriteByte('"')
	}
	if extraName != "" {
		if len(names) > 0 {
			b.WriteByte(',')
		}
		b.WriteString(extraName)
		b.WriteString(`="`)
		b.WriteString(extraValue)
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

var (
	labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }
func escapeHelp(s string) string  { return helpEscaper.Replace(s) }

func formatFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}
