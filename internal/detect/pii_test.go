package detect

import "testing"

// The card numbers below are the public test numbers that payment networks
// publish for integration testing; they pass the Luhn check but are not
// real cards.
func TestCardNumbersAreDetected(t *testing.T) {
	cards := []string{
		"4242424242424242",    // Visa test card
		"4242 4242 4242 4242", // grouped with spaces
		"5555-5555-5555-4444", // Mastercard, grouped with hyphens
		"378282246310005",     // American Express (15 digits)
		"6011111111111117",    // Discover
		"3530111333300000",    // JCB
	}
	for _, card := range cards {
		text := "charge the card " + card + " please"
		got := Scan(text, PII())
		if len(got) != 1 || got[0].Detector != "card_number" {
			t.Errorf("%q: findings = %+v, want one card_number", card, got)
			continue
		}
		if matched := text[got[0].Start:got[0].End]; matched != card {
			t.Errorf("matched %q, want %q", matched, card)
		}
	}
}

func TestNumbersThatAreNotCardsAreIgnored(t *testing.T) {
	benign := []string{
		"4242424242424241",            // fails the Luhn check
		"order 1234567890123 shipped", // starts with 1, no major network
		"4444444444444444",            // one repeated digit
		"424242424242",                // 12 digits, too short
		"42424242424242424242",        // 20 digits, too long
		"timestamp 1733912345678",     // epoch millis
		"call 054 123 4567",           // a phone number
		"4242  4242 4242 4242",        // double space breaks the grouping
	}
	for _, text := range benign {
		if got := Scan(text, PII()); len(got) != 0 {
			t.Errorf("Scan(%q) = %+v, want no findings", text, got)
		}
	}
}

func TestLuhnValid(t *testing.T) {
	for in, want := range map[string]bool{
		"79927398713": true, // the textbook example
		"79927398710": false,
		"0":           true,
		"18":          true,
		"17":          false,
	} {
		if got := luhnValid([]byte(in)); got != want {
			t.Errorf("luhnValid(%s) = %v, want %v", in, got, want)
		}
	}
}

func TestPIIIsNotPartOfSecrets(t *testing.T) {
	if got := Scan("card 4242424242424242", Secrets()); len(got) != 0 {
		t.Errorf("Secrets() matched a card number: %+v", got)
	}
}

func TestEmailAddressesAreDetected(t *testing.T) {
	for _, addr := range []string{
		"dana@example.com",
		"first.last+tag@mail.example.co.il",
		"ops_team-2@sub-domain.example.org",
	} {
		text := "please reply to " + addr + ", thanks"
		got := Scan(text, PII())
		if len(got) != 1 || got[0].Detector != "email_address" || text[got[0].Start:got[0].End] != addr {
			t.Errorf("%q: findings = %+v, want one email_address covering it", addr, got)
		}
	}
}

func TestTextThatIsNotAnEmailAddressIsIgnored(t *testing.T) {
	for _, text := range []string{
		"tag me @dana on the PR",
		"use the decorator @app.route",
		"git@github",             // no top-level domain
		"user@localhost",         // no dot in the domain
		"pip install pkg==1.0@x", // not a domain
	} {
		if got := Scan(text, PII()); len(got) != 0 {
			t.Errorf("Scan(%q) = %+v, want no findings", text, got)
		}
	}
}

func TestInternationalPhoneNumbersAreDetected(t *testing.T) {
	for _, phone := range []string{
		"+972541234567",
		"+972 54 123 4567",
		"+1-415-555-0132",
		"+44 20 7946 0958",
		"+49.30.901820",
	} {
		text := "call me at " + phone + " tomorrow"
		got := Scan(text, PII())
		if len(got) != 1 || got[0].Detector != "phone_number" || text[got[0].Start:got[0].End] != phone {
			t.Errorf("%q: findings = %+v, want one phone_number covering it", phone, got)
		}
	}
}

func TestNumbersThatAreNotInternationalPhonesAreIgnored(t *testing.T) {
	for _, text := range []string{
		"054-1234567",        // local format is not matched
		"version +1.2",       // too few digits
		"offset +0300",       // country codes do not start with 0
		"score +12345",       // too few digits
		"x = a +b + 1234567", // the "+" is followed by a letter
	} {
		if got := Scan(text, PII()); len(got) != 0 {
			t.Errorf("Scan(%q) = %+v, want no findings", text, got)
		}
	}
}
