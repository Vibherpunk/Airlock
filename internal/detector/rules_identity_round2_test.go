package detector

import "testing"

// Round 2: every proven name/PII variant must produce a masking finding
// (person / identity / pii_contact), never a hard-block category.
func TestRound2NameVariantsMasked(t *testing.T) {
	eng := NewEngine(nil, nil)
	cases := []string{
		"Jane Public",                 // canonical Titlecase
		"jane public",                 // lowercase lexicon
		"JANE PUBLIC",                 // ALL CAPS
		"jane Public",                 // mixed
		"Jane public",                 // mixed
		"Sean O'Brien",                // apostrophe
		"sean o'brien",                // lowercase apostrophe
		"Ronald McDonald",             // Mc
		"Douglas MacArthur",           // Mac
		"ronald mcdonald",             // lowercase Mc surname
		"José García",                 // accented
		"josé garcía",                 // lowercase accented
		"François Mitterrand",         // accented given
		"Public, Jane",                // reversed
		"PUBLIC, JANE",                // reversed caps
		"public, jane",                // reversed lowercase
		"Public, Jane M.",             // reversed + initial
		"Mary-Jane Watson",            // hyphenated given
		"Jane Smith-Jones",            // hyphenated surname
		"mary-jane watson",            // lowercase hyphenated
		"Jane Marie Public",           // middle name
		"Jane M. Public",              // middle initial
		"Jane M Public",               // middle initial no dot
		"Jane  Public",                // double space
		"Jane\tPublic",                // tab split
		"Jane\nPublic",                // newline split
		"Ludwig van Beethoven",        // particle (Titlecase generic)
		"Jane van Dam",                // particle
		"first_name: Jane",            // single, strong label
		"patient_name=jane",           // single lowercase, JSON ctx form
		"last_name: Public",           // single surname label
		"name: Jane",                  // single, weak label Titlecase
		"Dr. Smith",                   // title + single
		"patient Jane Public arrived", // weak label pair
		`{"jane_public": true}`,       // snake_case key
		`{"Jane_Public": true}`,       // Title snake
		`{"JANE_PUBLIC": true}`,       // caps snake
		`{"jane_public_ssn": "x"}`,    // snake with suffix segment
		`{"janePublic": true}`,        // camelCase key
		`{"JanePublic": true}`,        // PascalCase key
		`{"janePublicSsn": "x"}`,      // camel with suffix segment
		"guardian_name: zzyzx",        // single non-lexicon, strong label
		"contact: Jane Public",        // labeled pair
	}
	for _, c := range cases {
		findings := eng.Scan(c)
		if !hasCategory(findings, "person") {
			t.Errorf("MISSED person name %q: %+v", c, findings)
		}
		if hasCategory(findings, CatSecret) {
			t.Errorf("name %q produced secret (hard-block) finding: %+v", c, findings)
		}
	}
}

func TestRound2BareIdentityAndContactMasked(t *testing.T) {
	eng := NewEngine(nil, nil)
	identity := []string{
		"1984-07-19",    // bare ISO DOB
		"07/19/1984",    // bare US DOB
		"7-19-1984",     // bare dash DOB
		"07/19/84",      // bare 2-digit-year DOB
		"19840719",      // compact DOB
		"July 19, 1984", // bare written DOB
		"19 July 1984",  // bare written DOB reversed
		"Jul 19 1984",   // abbreviated written DOB
		"412.34.5678",   // dotted SSN
		"412 34 5678",   // spaced SSN
		"412-34 5678",   // mixed SSN
		"412/34/5678",   // slashed SSN
		"412345678",     // bare SSN
		"record 412345678 end",
		"19-Jul-1984", "Jul-19-1984", "1984/07/19", "07.19.1984",
	}
	for _, c := range identity {
		if !hasCategory(eng.Scan(c), CatIdentity) {
			t.Errorf("MISSED identity %q: %+v", c, eng.Scan(c))
		}
	}
	contact := []string{
		"2062345678",            // bare phone
		"+12062345678",          // bare phone with country code
		"12062345678",           // bare phone with leading 1
		"206.234.5678",          // dotted phone, no context
		"(206)2345678",          // paren, no separator
		"(206) 234-5678",        // paren standard
		"206 234 5678",          // spaced phone
		"742 evergreen terrace", // lowercase address
		"123 main st",           // lowercase abbreviated address
		"742 Evergreen Terrace, Springfield, IL 62704",
		"742 evergreen terrace, springfield, il 62704", // full lowercase
		"PO Box 1234",
		"P.O. Box 1234",
		"p.o. box 99, seattle, wa 98101",
		"Post Office Box 42",
		"seattle, wa 98101", // city/state/zip lowercase
		"206/234/5678", "POB 1234",
	}
	for _, c := range contact {
		if !hasCategory(eng.Scan(c), CatPIIContact) {
			t.Errorf("MISSED pii_contact %q: %+v", c, eng.Scan(c))
		}
	}
}

// Accounting/business Titlecase must NOT be masked as a person.
func TestRound2AccountingTitlecaseNotPerson(t *testing.T) {
	eng := NewEngine(nil, nil)
	cases := []string{
		"Accounts Payable",
		"Accounts Receivable",
		"General Ledger",
		"Balance Sheet",
		"Income Statement",
		"Cash Flow",
		"Retained Earnings",
		"Trial Balance",
		"Journal Entry",
		"Fiscal Year",
		"ACCOUNTS PAYABLE",
		"GENERAL LEDGER",
		"accounts payable",
		"Human Resources",
		"Customer Service",
		"New York",
		"San Francisco",
		"United States",
		"High School",
		"Machine Learning",
		"Open Source",
		"Seattle, Washington",
		"user_name",
		"created_at",
		"lookupVendor",
		"UserAccount",
		"patient presented with fever",
		"name: lookup_vendor",
	}
	for _, c := range cases {
		if hasCategory(eng.Scan(c), "person") {
			t.Errorf("FALSE POSITIVE person on %q: %+v", c, eng.Scan(c))
		}
	}
}

// Secrets stay hard-block category even alongside maskable PII.
func TestRound2SecretStillSecret(t *testing.T) {
	eng := NewEngine(nil, nil)
	sample := "Jane Public key sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7"
	if !hasCategory(eng.Scan(sample), CatSecret) {
		t.Errorf("secret not detected alongside name: %+v", eng.Scan(sample))
	}
}

// Ordinary prose must not be masked as person names: acronym tails
// ("OK. After") and comma prose ("result, reply") degraded gated prompts
// (Infinitary connection check, Dec 31 2026).
func TestProseNotMaskedAsNames(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, c := range []string{
		"After its result, reply with only FIRSTMATE_CUSTOM_API_OK.",
		"OK. After that, do it again.",
		"OK. Do not call any other action.",
		"the result, reply was sent and the report, summary followed.",
		"check the config, settings and the output, format before merging.",
		"it finished, then restarted, because the queue, worker had stalled.",
	} {
		if findings := eng.Scan(c); hasCategory(findings, "person") {
			t.Errorf("prose %q masked as person: %+v", c, findings)
		}
	}
	for _, c := range []string{"J. Public", "Public, Jane", "Jane P.", "PUBLIC, JANE", "public, jane"} {
		if findings := eng.Scan(c); !hasCategory(findings, "person") {
			t.Errorf("legit name %q missed: %+v", c, findings)
		}
	}
}

// Dec 31 2026 canary fails: lowercase non-lexicon name and digit-by-digit
// spaced SSN must mask; ordinary lowercase prose must not.
func TestLowercaseRareNameAndDigitSpacedSSN(t *testing.T) {
	eng := NewEngine(nil, nil)
	masked := []string{
		"zebedee quuxworth",
		"zebedee quuxworth called about the appointment",
		"quuxworth, zebedee",
		"zebedee.quuxworth",
		"zebedee_quuxworth",
		"jane quuxworth",
		"4 1 2 3 4 5 6 7 8",
		"ssn 4 1 2 3 4 5 6 7 8 on file",
		"4-1-2-3-4-5-6-7-8",
		"4.1.2.3.4.5.6.7.8",
	}
	for _, c := range masked {
		f := eng.Scan(c)
		if !hasCategory(f, "person") && !hasCategory(f, CatIdentity) {
			t.Errorf("MISSED %q: %+v", c, f)
		}
	}
	prose := []string{
		"the purple elephant crossed the river",
		"quantum banana bread recipe",
		"please review the configuration deployment pipeline carefully",
		"the server restarted after the database migration finished",
		"happy birthday and welcome home",
		"check the config, settings and the output, format before merging",
		"she called about the appointment yesterday morning",
		"the golden retriever played in the garden",
		"count 1 2 3 4 5 6 7 8 9 10 slowly",
		"version 4 1 2 shipped today",
	}
	for _, c := range prose {
		if f := eng.Scan(c); hasCategory(f, "person") {
			t.Errorf("FALSE POSITIVE person on %q: %+v", c, f)
		}
	}
	// Longer separated digit run must not produce a digit-spaced SSN window.
	if f := eng.Scan("4 1 2 3 4 5 6 7 8 9"); hasCategory(f, CatIdentity) {
		for _, x := range f {
			if x.RuleID == "identity_us_ssn_digit_spaced" {
				t.Errorf("digit-spaced SSN matched window of longer run: %+v", f)
			}
		}
	}
}
