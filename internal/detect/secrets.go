package detect

import (
	"regexp"
	"strings"
)

// regexDetector reports every match of a regular expression.
type regexDetector struct {
	name string
	re   *regexp.Regexp
}

func (d regexDetector) Name() string { return d.name }

func (d regexDetector) Scan(s string) []Finding {
	locs := d.re.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return nil
	}
	out := make([]Finding, 0, len(locs))
	for _, loc := range locs {
		out = append(out, Finding{Detector: d.name, Start: loc[0], End: loc[1]})
	}
	return out
}

// hinted wraps a detector with literal substrings that every match is
// known to contain, and skips the scan when none of them occur. Go's regexp
// can only skip ahead on a literal at the very start of a pattern, and most
// patterns here start with \b, so without the hint the engine tries every
// position of a mostly clean prompt.
type hinted struct {
	Detector
	hints []string
}

// withHints returns d guarded by hints. Each hint must be a substring of
// every possible match, or matches would be missed.
func withHints(d Detector, hints ...string) Detector {
	return hinted{Detector: d, hints: hints}
}

func (h hinted) Scan(s string) []Finding {
	for _, hint := range h.hints {
		if strings.Contains(s, hint) {
			return h.Detector.Scan(s)
		}
	}
	return nil
}

// submatchDetector reports one capture group of every match, so a finding
// can cover just the sensitive part of a larger pattern (for example the
// password inside a connection URL). Matches for which skip returns true are
// ignored.
type submatchDetector struct {
	name  string
	re    *regexp.Regexp
	group int
	skip  func(match string) bool
}

func (d submatchDetector) Name() string { return d.name }

func (d submatchDetector) Scan(s string) []Finding {
	var out []Finding
	for _, m := range d.re.FindAllStringSubmatchIndex(s, -1) {
		start, end := m[2*d.group], m[2*d.group+1]
		if start < 0 || (d.skip != nil && d.skip(s[start:end])) {
			continue
		}
		out = append(out, Finding{Detector: d.name, Start: start, End: end})
	}
	return out
}

// databaseURL matches the password in user:password@host connection URLs for
// common databases and message brokers, including SQLAlchemy-style
// "scheme+driver" and JDBC ("jdbc:postgresql://") forms.
var databaseURL = regexp.MustCompile(
	`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|cockroachdb)` +
		`(?:\+[a-z0-9]+)?://[^\s:/@]*:([^\s/@]+)@`)

// isPlaceholderPassword reports values that are clearly not real passwords:
// template variables and the stock examples found in documentation. Real
// allow-listing is a separate, configurable feature.
func isPlaceholderPassword(p string) bool {
	switch {
	case strings.HasPrefix(p, "$"), strings.HasPrefix(p, "<"), strings.HasPrefix(p, "{{"), strings.HasPrefix(p, "%("):
		return true
	case strings.Trim(p, "*") == "":
		return true
	}
	switch strings.ToLower(p) {
	case "password", "pass", "passwd", "secret", "changeme":
		return true
	}
	return false
}

// Secrets returns the built-in credential detectors.
//
// Every pattern targets a format with a fixed, vendor-specific prefix or
// structure. That keeps false positives low enough for the gateway to block
// on a match: there is deliberately no generic "high-entropy string" rule.
func Secrets() []Detector {
	return []Detector{
		// Long-term (AKIA) and temporary (ASIA) AWS access key IDs.
		withHints(regexDetector{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)}, "AKIA", "ASIA"),
		// Classic GitHub tokens: personal (ghp), OAuth (gho), user-to-server
		// (ghu), server-to-server (ghs) and refresh (ghr).
		withHints(regexDetector{"github_token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}\b`)},
			"ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
		// Fine-grained GitHub personal access tokens.
		withHints(regexDetector{"github_token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,255}`)}, "github_pat_"),
		// Slack bot, user, app, refresh and legacy tokens.
		withHints(regexDetector{"slack_token", regexp.MustCompile(`\bxox[abeprs]-[A-Za-z0-9-]{10,}`)}, "xox"),
		// API keys in the "sk-" family used by several LLM providers.
		withHints(regexDetector{"llm_api_key", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`)}, "sk-"),
		// Google API keys (Maps, Gemini, Firebase and other Google Cloud
		// APIs): "AIza" followed by 35 URL-safe base64 characters.
		withHints(regexDetector{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)}, "AIza"),
		// Stripe secret (sk_) and restricted (rk_) keys, live and test mode.
		// Test keys cannot move money but do expose account data, so they are
		// matched too. Publishable keys (pk_) are public by design and are not.
		withHints(regexDetector{"stripe_key", regexp.MustCompile(`\b[sr]k_(?:live|test)_[0-9A-Za-z]{24,247}\b`)},
			"k_live_", "k_test_"),
		// npm access tokens: "npm_" followed by 36 alphanumerics.
		withHints(regexDetector{"npm_token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)}, "npm_"),
		// PyPI API tokens are macaroons whose first bytes always encode the
		// location "pypi.org", which gives them a fixed base64 prefix.
		withHints(regexDetector{"pypi_token", regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`)}, "pypi-AgEIcHlwaS5vcmc"),
		// Passwords in database and broker connection URLs. Only the password
		// is reported, so redaction keeps the rest of the URL readable.
		withHints(submatchDetector{"database_password", databaseURL, 1, isPlaceholderPassword}, "://"),
		// JSON Web Tokens: three base64url segments, the first two of which
		// are JSON objects and therefore start with "eyJ".
		withHints(regexDetector{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)}, "eyJ"),
		// PEM private keys. The match runs to the END line, or to the end of
		// the string when the key is truncated, so no key material survives.
		regexDetector{"private_key", regexp.MustCompile(
			`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\z)`)},
	}
}
