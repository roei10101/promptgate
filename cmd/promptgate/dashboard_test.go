package main

import (
	"io"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/metrics"
)

// A renamed metric would leave a panel of the example dashboard empty, and a
// new one would be missing from it, without anything failing.
func TestExampleDashboardMatchesTheMetrics(t *testing.T) {
	opts, err := parseOptions([]string{"-upstream", "https://api.example"}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	registry := metrics.NewRegistry()
	if _, err = newGateway(opts, nil, env(nil), slog.New(slog.DiscardHandler), registry); err != nil {
		t.Fatal(err)
	}
	var exposed strings.Builder
	if _, err = registry.WriteTo(&exposed); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, m := range regexp.MustCompile(`# TYPE (\S+)`).FindAllStringSubmatch(exposed.String(), -1) {
		want = append(want, m[1])
	}

	dashboard, err := os.ReadFile("../../examples/grafana-dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, name := range regexp.MustCompile(`promptgate_\w+`).FindAllString(string(dashboard), -1) {
		got = append(got, strings.TrimSuffix(name, "_bucket"))
	}

	slices.Sort(want)
	slices.Sort(got)
	if got = slices.Compact(got); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("the dashboard uses %v\nthe gateway exports %v", got, want)
	}
}
