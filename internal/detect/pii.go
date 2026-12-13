package detect

import "regexp"

// PII returns the built-in detectors for personal data.
//
// They are separate from Secrets because personal data is often legitimate
// in a prompt ("draft a reply to dana@example.com"), so blocking on it by
// default would break real use. Callers opt in.
func PII() []Detector {
	return []Detector{
		cardNumberDetector{},
		// E-mail addresses: a dot-atom local part, then a domain with at
		// least one dot and an alphabetic top-level domain.
		withHints(regexDetector{"email_address", regexp.MustCompile(
			`\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b`)}, "@"),
		// Phone numbers in international format: a leading "+", a country
		// code that does not start with 0, and 8 to 15 digits in total,
		// optionally separated by single spaces, dots or hyphens. Local
		// formats ("054-1234567") are ambiguous with other numbers and are
		// deliberately not matched.
		regexDetector{"phone_number", regexp.MustCompile(`\+[1-9](?:[ .-]?\d){7,14}\b`)},
	}
}

// cardCandidate matches 13 to 19 digits, optionally grouped with single
// spaces or hyphens, as payment card numbers are written.
var cardCandidate = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)

// cardNumberDetector reports payment card numbers. A digit run only counts
// when it passes the Luhn checksum and starts like a card issued by a major
// network, which rules out most order numbers, timestamps and IDs.
type cardNumberDetector struct{}

func (cardNumberDetector) Name() string { return "card_number" }

func (cardNumberDetector) Scan(s string) []Finding {
	var out []Finding
	for _, loc := range cardCandidate.FindAllStringIndex(s, -1) {
		digits := make([]byte, 0, 19)
		for i := loc[0]; i < loc[1]; i++ {
			if c := s[i]; c >= '0' && c <= '9' {
				digits = append(digits, c)
			}
		}
		if isCardNumber(digits) {
			out = append(out, Finding{Detector: "card_number", Start: loc[0], End: loc[1]})
		}
	}
	return out
}

// isCardNumber reports whether digits look like a real payment card number:
// 13-19 digits, a first digit used by Visa, Mastercard, Amex, Discover, JCB,
// UnionPay or Diners (2-6), not one repeated digit, and a valid Luhn check
// digit.
func isCardNumber(digits []byte) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	if digits[0] < '2' || digits[0] > '6' {
		return false
	}
	same := true
	for _, d := range digits[1:] {
		if d != digits[0] {
			same = false
			break
		}
	}
	if same {
		return false
	}
	return luhnValid(digits)
}

// luhnValid implements the Luhn (mod 10) checksum used by payment cards.
func luhnValid(digits []byte) bool {
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}
