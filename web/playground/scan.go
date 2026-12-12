package main

import (
	"github.com/roei10101/promptgate/internal/detect"
)

// Segment is a run of the scanned text. Detector is empty for plain text and
// names the detector for a match, so the page can highlight matches without
// converting Go byte offsets into JavaScript string indices.
type Segment struct {
	Text     string `json:"text"`
	Detector string `json:"detector,omitempty"`
}

// Result is what the playground shows for one prompt: the same findings and
// redaction the gateway would apply to a string inside a request body.
type Result struct {
	Segments  []Segment `json:"segments"`
	Detectors []string  `json:"detectors"`
	Redacted  string    `json:"redacted"`
}

// analyze scans text with the gateway's detectors. Personal-data detectors
// run only when pii is true, matching the gateway's -pii flag.
func analyze(text string, pii bool) Result {
	ds := detect.Secrets()
	if pii {
		ds = append(ds, detect.PII()...)
	}
	findings := detect.Scan(text, ds)

	res := Result{Segments: []Segment{}, Detectors: []string{}, Redacted: detect.Redact(text, findings)}
	seen := map[string]bool{}
	pos := 0
	for _, f := range findings {
		if f.Start > pos {
			res.Segments = append(res.Segments, Segment{Text: text[pos:f.Start]})
		}
		res.Segments = append(res.Segments, Segment{Text: text[f.Start:f.End], Detector: f.Detector})
		pos = f.End
		if !seen[f.Detector] {
			seen[f.Detector] = true
			res.Detectors = append(res.Detectors, f.Detector)
		}
	}
	if pos < len(text) {
		res.Segments = append(res.Segments, Segment{Text: text[pos:]})
	}
	return res
}
