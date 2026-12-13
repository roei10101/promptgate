package detect

import (
	"strings"
	"testing"
)

// The fake credentials below are assembled at run time so that no
// credential-shaped literal is committed to the repository, which would trip
// secret scanners (including this project's own detectors).
var (
	fakeAWS     = "AKIA" + strings.Repeat("Q", 16)
	fakeGitHub  = "ghp_" + strings.Repeat("a1B2", 9)
	fakeFinePAT = "github_pat_" + strings.Repeat("a1B2_", 6)
	fakeSlack   = "xoxb-" + strings.Repeat("12345-", 3) + "abcdef"
	fakeLLMKey  = "sk-" + "proj-" + strings.Repeat("x9", 16)
	fakeJWT     = "eyJ" + strings.Repeat("a", 12) + ".eyJ" + strings.Repeat("b", 12) + "." + strings.Repeat("c", 12)
	fakeGoogle  = "AIza" + strings.Repeat("Sy9_", 8) + "a-B"
	fakeStripe  = "sk_" + "live_" + strings.Repeat("4eC39HqLyjWDarjt", 2)
	fakeNPM     = "npm_" + strings.Repeat("a1B2c3", 6)
	fakePyPI    = "pypi-" + "AgEIcHlwaS5vcmc" + strings.Repeat("Q2xh_-", 10)
	fakePEM     = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA " + "PRIVATE KEY-----"
)

func TestSecretsDetectEachFormat(t *testing.T) {
	cases := []struct {
		name, secret, detector string
	}{
		{"aws access key id", fakeAWS, "aws_access_key_id"},
		{"aws temporary key id", "ASIA" + strings.Repeat("7", 16), "aws_access_key_id"},
		{"github classic token", fakeGitHub, "github_token"},
		{"github fine-grained token", fakeFinePAT, "github_token"},
		{"slack bot token", fakeSlack, "slack_token"},
		{"llm api key", fakeLLMKey, "llm_api_key"},
		{"jwt", fakeJWT, "jwt"},
		{"google api key", fakeGoogle, "google_api_key"},
		{"stripe secret key", fakeStripe, "stripe_key"},
		{"stripe restricted test key", "rk_" + "test_" + strings.Repeat("Ab1", 9), "stripe_key"},
		{"npm token", fakeNPM, "npm_token"},
		{"pypi token", fakePyPI, "pypi_token"},
		{"pem private key", fakePEM, "private_key"},
		{"pem key without a type", "-----BEGIN " + "PRIVATE KEY-----\nabc\n-----END " + "PRIVATE KEY-----", "private_key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := "please debug this: " + tc.secret + " thanks"
			got := Scan(text, Secrets())
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			if got[0].Detector != tc.detector {
				t.Errorf("detector = %q, want %q", got[0].Detector, tc.detector)
			}
			if matched := text[got[0].Start:got[0].End]; matched != tc.secret {
				t.Errorf("matched span %q, want the whole secret %q", matched, tc.secret)
			}
		})
	}
}

func TestSecretsIgnoreOrdinaryText(t *testing.T) {
	benign := []string{
		"",
		"What is the capital of France?",
		"My AWS account is misconfigured, the AKIA prefix docs are confusing.",
		"Use the sk-learn package and the ghp_ prefix convention.",
		"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
		"-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----",
		"commit 5b313676b187cb2ece76cc5ba1b6f318f8d18fb5 broke the build",
		"eyJhbGciOiJub25lIn0 is only a JWT header, not a token",
		"XAKIA" + strings.Repeat("Q", 16),          // prefix is not at a word boundary
		"run npm_install_hook before publishing",   // npm_ prefix in an identifier
		"pypi-" + "AgEI" + strings.Repeat("Q", 60), // not issued by pypi.org
		"pk_" + "live_" + strings.Repeat("Ab1", 9), // publishable keys are public
		"AIza" + strings.Repeat("x", 20),           // too short to be a Google API key
	}
	for _, text := range benign {
		if got := Scan(text, Secrets()); len(got) != 0 {
			t.Errorf("Scan(%q) = %+v, want no findings", text, got)
		}
	}
}

func TestScanReturnsSortedDisjointFindings(t *testing.T) {
	text := fakeGitHub + " and " + fakeAWS + " and " + fakeAWS
	got := Scan(text, Secrets())
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(got), got)
	}
	want := []string{"github_token", "aws_access_key_id", "aws_access_key_id"}
	prevEnd := 0
	for i, f := range got {
		if f.Detector != want[i] {
			t.Errorf("finding %d: detector = %q, want %q", i, f.Detector, want[i])
		}
		if f.Start < prevEnd {
			t.Errorf("finding %d overlaps the previous one: %+v", i, f)
		}
		prevEnd = f.End
	}
}

func TestScanDropsOverlappingFindings(t *testing.T) {
	// A private key that happens to contain a token-shaped line must be
	// reported once, as the enclosing key.
	text := "-----BEGIN " + "PRIVATE KEY-----\n" + fakeAWS + "\n-----END " + "PRIVATE KEY-----"
	got := Scan(text, Secrets())
	if len(got) != 1 || got[0].Detector != "private_key" {
		t.Fatalf("got %+v, want a single private_key finding", got)
	}
}

func TestTruncatedPrivateKeyIsMatchedToEndOfText(t *testing.T) {
	text := "key: -----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXk"
	got := Scan(text, Secrets())
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	if got[0].End != len(text) {
		t.Errorf("End = %d, want %d (end of text)", got[0].End, len(text))
	}
}

func TestRedact(t *testing.T) {
	text := "id=" + fakeAWS + " token=" + fakeGitHub + "."
	got := Redact(text, Scan(text, Secrets()))
	want := "id=[REDACTED:aws_access_key_id] token=[REDACTED:github_token]."
	if got != want {
		t.Errorf("Redact = %q, want %q", got, want)
	}
}

func TestRedactWithoutFindingsReturnsInput(t *testing.T) {
	if got := Redact("hello", nil); got != "hello" {
		t.Errorf("Redact = %q, want %q", got, "hello")
	}
}

func TestDatabaseURLPasswordIsDetected(t *testing.T) {
	password := "Tr0ub4dor" + "-and-3"
	urls := []string{
		"postgres://app:" + password + "@db.internal:5432/orders",
		"postgresql+psycopg2://app:" + password + "@localhost/orders",
		"jdbc:postgresql://app:" + password + "@db.internal/orders",
		"mysql://root:" + password + "@127.0.0.1:3306",
		"mongodb+srv://svc:" + password + "@cluster0.example.net/test",
		"rediss://:" + password + "@cache.internal:6380/0",
		"amqp://guest:" + password + "@rabbit:5672/",
		"MSSQL://sa:" + password + "@sql.internal",
	}
	for _, u := range urls {
		text := "my connection string is " + u + " - why does it time out?"
		got := Scan(text, Secrets())
		if len(got) != 1 || got[0].Detector != "database_password" {
			t.Errorf("%s: findings = %+v, want one database_password", u, got)
			continue
		}
		if matched := text[got[0].Start:got[0].End]; matched != password {
			t.Errorf("%s: matched %q, want only the password %q", u, matched, password)
		}
	}
}

func TestDatabaseURLRedactionKeepsTheRestOfTheURL(t *testing.T) {
	text := "postgres://app:" + "hunter2-real" + "@db.internal:5432/orders"

	got := Redact(text, Scan(text, Secrets()))

	if want := "postgres://app:[REDACTED:database_password]@db.internal:5432/orders"; got != want {
		t.Errorf("Redact = %q, want %q", got, want)
	}
}

func TestDatabaseURLWithoutARealPasswordIsIgnored(t *testing.T) {
	benign := []string{
		"postgres://app@db.internal/orders",                 // no password
		"postgres://db.internal:5432/orders",                // port, not a password
		"postgres://app:${DB_PASSWORD}@db.internal/orders",  // template variable
		"postgres://app:$PGPASSWORD@db.internal/orders",     // shell variable
		"mysql://root:<password>@localhost",                 // documentation placeholder
		"mysql://root:{{ db_password }}@localhost",          // Jinja template
		"redis://:********@cache:6379",                      // already masked
		"postgresql://user:password@localhost:5432/mydb",    // stock example
		"https://user:" + "hunter2-real" + "@example.com/x", // not a database URL
	}
	for _, text := range benign {
		if got := Scan(text, Secrets()); len(got) != 0 {
			t.Errorf("Scan(%q) = %+v, want no findings", text, got)
		}
	}
}

// countingDetector records how often it is asked to scan.
type countingDetector struct{ calls *int }

func (countingDetector) Name() string { return "counting" }

func (d countingDetector) Scan(string) []Finding {
	*d.calls++
	return []Finding{{Detector: "counting", Start: 0, End: 1}}
}

func TestHintedScansOnlyWhenAHintOccurs(t *testing.T) {
	calls := 0
	d := withHints(countingDetector{&calls}, "AKIA", "ASIA")
	if got := d.Scan("no credentials here"); got != nil || calls != 0 {
		t.Fatalf("Scan without hint = %v after %d calls, want nil and no call", got, calls)
	}
	if got := d.Scan("key ASIA..."); len(got) != 1 || calls != 1 {
		t.Fatalf("Scan with hint = %v after %d calls, want one finding from one call", got, calls)
	}
	if d.Name() != "counting" {
		t.Fatalf("Name() = %q, want the wrapped detector's name", d.Name())
	}
}
