package proxy

import (
	"bytes"
	"encoding/json"
	"strconv"

	"github.com/roei10101/promptgate/internal/detect"
)

// Violation is a finding located inside a JSON request body. It carries the
// JSON path of the string that matched but never the matched text itself.
type Violation struct {
	Detector string `json:"detector"`
	Path     string `json:"path"`
}

// inspectJSON scans every string value in a JSON document.
//
// It returns the violations it found and a copy of the document in which
// each match whose detector redact accepts is replaced by a redaction
// marker; a nil redact accepts every detector. When nothing was redacted,
// redacted is body itself. ok is false when body is not a single valid JSON
// document; the caller then forwards it untouched. Object keys are not
// scanned.
func inspectJSON(body []byte, detectors []detect.Detector, redact func(detector string) bool) (violations []Violation, redacted []byte, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	// Keep numbers as written so that re-encoding cannot change them.
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, false
	}
	if dec.More() {
		return nil, nil, false
	}

	w := walker{detectors: detectors, redact: redact}
	doc = w.walk(doc, "")
	if w.redactions == 0 {
		return w.violations, body, true
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, nil, false
	}
	return w.violations, bytes.TrimRight(buf.Bytes(), "\n"), true
}

// walker carries the state of one inspectJSON pass.
type walker struct {
	detectors  []detect.Detector
	redact     func(detector string) bool
	violations []Violation
	redactions int
}

// walk returns v with matching string values redacted, recording one
// violation per finding. path is the JSON path of v, e.g.
// "messages[0].content".
func (w *walker) walk(v any, path string) any {
	switch t := v.(type) {
	case string:
		findings := detect.Scan(t, w.detectors)
		if len(findings) == 0 {
			return t
		}
		keep := findings[:0:0]
		for _, f := range findings {
			w.violations = append(w.violations, Violation{Detector: f.Detector, Path: path})
			if w.redact == nil || w.redact(f.Detector) {
				keep = append(keep, f)
			}
		}
		if len(keep) == 0 {
			return t
		}
		w.redactions += len(keep)
		return detect.Redact(t, keep)
	case []any:
		for i, item := range t {
			t[i] = w.walk(item, path+"["+strconv.Itoa(i)+"]")
		}
		return t
	case map[string]any:
		for key, item := range t {
			child := key
			if path != "" {
				child = path + "." + key
			}
			t[key] = w.walk(item, child)
		}
		return t
	default:
		return v
	}
}
