package detect

import (
	"strings"
	"testing"
)

func TestAllowListDropsExactMatchesOnly(t *testing.T) {
	testKey := "AKIA" + strings.Repeat("T", 16)
	ds := AllowList(Secrets(), []string{testKey})

	text := "fixture " + testKey + " real " + fakeAWS
	findings := Scan(text, ds)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want only the real key: %+v", len(findings), findings)
	}
	if got := text[findings[0].Start:findings[0].End]; got != fakeAWS {
		t.Errorf("reported %q, want the key that is not allow-listed", got)
	}
}

func TestAllowListDoesNotHideLongerMatches(t *testing.T) {
	// The allowed value is a prefix of the token in the text. The detector
	// matches the whole token, which is not on the list, so it is reported.
	short := "ghp_" + strings.Repeat("a1B2", 9)
	long := short + "XYZ"
	findings := Scan("token "+long, AllowList(Secrets(), []string{short}))
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
}

func TestAllowListKeepsDetectorNames(t *testing.T) {
	plain := Secrets()
	wrapped := AllowList(plain, []string{"anything"})
	if len(wrapped) != len(plain) {
		t.Fatalf("got %d detectors, want %d", len(wrapped), len(plain))
	}
	for i := range plain {
		if wrapped[i].Name() != plain[i].Name() {
			t.Errorf("detector %d renamed from %q to %q", i, plain[i].Name(), wrapped[i].Name())
		}
	}
}

func TestAllowListWithoutValuesIsANoOp(t *testing.T) {
	plain := Secrets()
	got := AllowList(plain, []string{"", ""})
	if &got[0] != &plain[0] {
		t.Error("detectors were wrapped although no value is allowed")
	}
}
