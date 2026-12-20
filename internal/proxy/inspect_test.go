package proxy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/detect"
)

func TestInspectJSONRedactsOnlyAcceptedDetectors(t *testing.T) {
	body := []byte(`{"a":"key ` + fakeAWS + `","b":"token ` + fakeGitHub + `"}`)
	onlyAWS := func(d string) bool { return d == "aws_access_key_id" }

	violations, redacted, ok := inspectJSON(body, detect.Secrets(), nil, onlyAWS)
	if !ok {
		t.Fatal("valid JSON reported as uninspectable")
	}
	if len(violations) != 2 {
		t.Fatalf("got %d violations, want 2 (one per detector): %+v", len(violations), violations)
	}
	got := string(redacted)
	if strings.Contains(got, fakeAWS) || !strings.Contains(got, "[REDACTED:aws_access_key_id]") {
		t.Errorf("the AWS key was not redacted: %s", got)
	}
	if !strings.Contains(got, fakeGitHub) {
		t.Errorf("the GitHub token was redacted although its detector was not accepted: %s", got)
	}
}

func TestInspectJSONKeepsBodyWhenNothingIsRedacted(t *testing.T) {
	// Spacing and key order that re-encoding would change.
	body := []byte(`{ "z": 1, "a": "token ` + fakeGitHub + `" }`)
	none := func(string) bool { return false }

	violations, redacted, ok := inspectJSON(body, detect.Secrets(), nil, none)
	if !ok || len(violations) != 1 {
		t.Fatalf("ok = %v, violations = %+v; want one violation", ok, violations)
	}
	if !bytes.Equal(redacted, body) {
		t.Errorf("body was re-encoded although nothing was redacted:\n got %s\nwant %s", redacted, body)
	}
}
