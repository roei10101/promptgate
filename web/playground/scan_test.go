package main

import (
	"strings"
	"testing"
)

func TestAnalyzeClean(t *testing.T) {
	res := analyze("Summarise this paragraph about rate limiting.", false)
	if len(res.Detectors) != 0 {
		t.Fatalf("detectors = %v, want none", res.Detectors)
	}
	if len(res.Segments) != 1 || res.Segments[0].Detector != "" {
		t.Fatalf("segments = %+v, want one plain segment", res.Segments)
	}
	if res.Redacted != "Summarise this paragraph about rate limiting." {
		t.Fatalf("redacted = %q, want the input unchanged", res.Redacted)
	}
}

func TestAnalyzeEmpty(t *testing.T) {
	res := analyze("", true)
	if res.Segments == nil || res.Detectors == nil {
		t.Fatal("empty input must still encode as empty arrays, not null")
	}
	if len(res.Segments) != 0 {
		t.Fatalf("segments = %+v, want none", res.Segments)
	}
}

func TestAnalyzeSegmentsCoverInput(t *testing.T) {
	key := "AKIA" + strings.Repeat("Q", 16)
	text := "deploy failed with key " + key + " in eu-west-1"
	res := analyze(text, false)

	var b strings.Builder
	for _, s := range res.Segments {
		b.WriteString(s.Text)
	}
	if b.String() != text {
		t.Fatalf("segments joined = %q, want %q", b.String(), text)
	}
	if len(res.Segments) != 3 || res.Segments[1].Text != key || res.Segments[1].Detector != "aws_access_key_id" {
		t.Fatalf("segments = %+v, want the key as the middle segment", res.Segments)
	}
	if strings.Contains(res.Redacted, key) || !strings.Contains(res.Redacted, "[REDACTED:aws_access_key_id]") {
		t.Fatalf("redacted = %q", res.Redacted)
	}
}

func TestAnalyzePIIIsOptIn(t *testing.T) {
	text := "contact me at dana@example.com"
	if got := analyze(text, false).Detectors; len(got) != 0 {
		t.Fatalf("without pii: detectors = %v, want none", got)
	}
	if got := analyze(text, true).Detectors; len(got) != 1 || got[0] != "email_address" {
		t.Fatalf("with pii: detectors = %v, want [email_address]", got)
	}
}

func TestAnalyzeDetectorsAreUnique(t *testing.T) {
	a, b := "AKIA"+strings.Repeat("A", 16), "AKIA"+strings.Repeat("B", 16)
	res := analyze(a+" and "+b, false)
	if len(res.Detectors) != 1 {
		t.Fatalf("detectors = %v, want one entry per detector", res.Detectors)
	}
}

func TestAnalyzeMultibyteText(t *testing.T) {
	key := "AKIA" + strings.Repeat("Z", 16)
	text := "המפתח הוא " + key + " ✓"
	res := analyze(text, false)
	if len(res.Segments) != 3 || res.Segments[1].Text != key {
		t.Fatalf("segments = %+v, want the key isolated from multi-byte text", res.Segments)
	}
}
