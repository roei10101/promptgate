package detect

// AllowList wraps detectors so that a match whose text is exactly one of the
// given values is not reported. It is meant for values that are known to be
// safe but look like secrets: provider test keys, the example keys from API
// documentation, fixtures checked into a repository.
//
// Matching is on the whole finding, not on substrings, so allowing a test key
// never hides a real key that merely contains it. Empty values are ignored.
// With no usable values the detectors are returned unchanged.
func AllowList(detectors []Detector, values []string) []Detector {
	allowed := make(map[string]struct{}, len(values))
	for _, v := range values {
		if v != "" {
			allowed[v] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		return detectors
	}
	out := make([]Detector, len(detectors))
	for i, d := range detectors {
		out[i] = allowListed{Detector: d, allowed: allowed}
	}
	return out
}

// allowListed drops the findings of the wrapped detector whose text is in
// allowed. It keeps the wrapped detector's name, so per-detector settings
// keep working.
type allowListed struct {
	Detector
	allowed map[string]struct{}
}

func (a allowListed) Scan(s string) []Finding {
	findings := a.Detector.Scan(s)
	out := findings[:0]
	for _, f := range findings {
		if _, ok := a.allowed[s[f.Start:f.End]]; !ok {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
