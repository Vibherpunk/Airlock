package detector

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Vibherpunk/airlock/internal/config"
)

func hasCategory(findings []Finding, cat string) bool {
	for _, f := range findings {
		if f.Category == cat {
			return true
		}
	}
	return false
}

func TestSecretDetectionCatchesAllRealEnvFormats(t *testing.T) {
	eng := NewEngine(nil, nil)

	// Note: the Stripe fixture is written as a split string so GitHub secret
	// scanning does not reject the file; the runtime value is unchanged.
	mustCatch := []string{
		"STRIPE_KEY=sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7",
		"DB_PASSWORD=SuperSecretPassword123!",
		"DB_PASSWORD=airlock_live_prod_pw_99",
		"GITHUB_TOKEN=github_pat_11ABCDEFG0123456789_abcdefg",
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"DATABASE_URL=postgres://admin:MyP@ssw0rd99@db.prod.internal:5432/fin",
		"REDIS_URL=redis://:MyRedisPass99!@cache.internal:6379/0",
		"clientSecret: \"Xy9#mK2pQ8vR4tL1\"",
		"JWT=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop",
		"ANTHROPIC_API_KEY=sk-ant-api03-1234567890abcdefghijklmnop",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----",
		"Authorization: Bearer live_token_abc123XYZ789012345",
		"tok_sk-proj-1234567890abcdefghijklmnop",
	}

	for _, sample := range mustCatch {
		findings := eng.Scan(sample)
		// Env-assignment formats report secret_assignment (redacted, not blocked)
		// since 2026-11-23; both categories mean the value was caught.
		if !hasCategory(findings, CatSecret) && !hasCategory(findings, CatSecretAssignment) {
			t.Errorf("MISSED secret: %q (findings=%+v)", sample, findings)
		}
	}
}

func TestSecretDetectionNoFalsePositivesOnNormalCode(t *testing.T) {
	eng := NewEngine(nil, nil)

	mustPass := []string{
		"export STRIPE_KEY=$STRIPE_KEY",
		"awk '{print $1, $2}' data.csv",
		"const key = process.env.OPENAI_API_KEY;",
		"API_KEY=your_api_key",
		"DB_PASSWORD=changeme",
		"port := 8080; retries := 3; threshold := 600",
		"IRS 1099 threshold is $600 for contractors",
	}

	for _, sample := range mustPass {
		findings := eng.Scan(sample)
		if hasCategory(findings, CatSecret) {
			t.Errorf("FALSE POSITIVE secret on %q: %+v", sample, findings)
		}
	}
}

func TestIdentityFinanceHealthDetectors(t *testing.T) {
	eng := NewEngine([]config.CustomEntity{
		{Value: "Acme Holdings LLC", Category: "entity", Action: "redact"},
	}, []string{".gnupg/", "custom-vault.db"})

	cases := []struct {
		name string
		text string
		cat  string
	}{
		{"SSN", "Applicant SSN is 412-34-5678", CatIdentity},
		{"SSN Undashed", "SSN is 412345678", CatIdentity},
		{"EIN", "IRS EIN: 84-1234567 on W-9", CatIdentity},
		{"Passport", "Passport No: C12345678", CatIdentity},
		{"DOB written", "Born on July 19, 1984", CatIdentity},
		{"Visa Luhn", "Charge card 4532-0151-1283-0366", CatFinanceCard},
		{"Visa dots", "Card 4532.0151.1283.0366", CatFinanceCard},
		{"ABA Routing", "Bank wire routing 021000021", CatFinanceAccount},
		{"IBAN lower", "Transfer to de89370400440532013000", CatFinanceAccount},
		{"Bank Acct no colon", "Checking Account 004829104821", CatFinanceAccount},
		{"Tax 1040", "Form 1040 adjusted gross income $412,500", CatFinanceAccount},
		{"MRN", "Patient MRN: 99482104", CatHealth},
		{"NPI", "Prescriber NPI 1234567893", CatHealth},
		{"DEA", "Prescriber DEA AB1234563", CatHealth},
		{"ICD10 dotted", "Patient diagnosis ICD-10 E11.9 uncontrolled", CatHealth},
		{"ICD10 3-char", "Patient diagnosis ICD-10 I10 hypertension", CatHealth},
		{"HL7", "MSH|^~\\&|LAB|HOSP|||\nPID|1||994821", CatHealth},
		{"FHIR kv", "resourceType=Patient", CatHealth},
		{"Email", "Reach me at jane.real@acme.io", CatPIIContact},
		{"Custom Entity case-insensitive", "Invoice for acme holdings llc", CatEntity},
		{"gnupg path", "Read /Users/alice/.gnupg/secring.gpg", CatPath},
		{"custom sensitive path", "Open /Users/alice/custom-vault.db", CatPath},
	}

	for _, tc := range cases {
		findings := eng.Scan(tc.text)
		if !hasCategory(findings, tc.cat) {
			t.Errorf("%s: expected category %q in %q, got %+v", tc.name, tc.cat, tc.text, findings)
		}
	}
}

func TestEvasionResistanceUnicodeURLBase64(t *testing.T) {
	eng := NewEngine(nil, nil)

	// Zero-width space & Word Joiner (\u2060) inside SSN
	if !hasCategory(eng.Scan("412\u200b-34\u2060-5678"), CatIdentity) {
		t.Errorf("missed zero-width/word-joiner obfuscated SSN")
	}

	// Fullwidth & mathematical monospace digits SSN
	if !hasCategory(eng.Scan("４１２-３４-５６７８"), CatIdentity) {
		t.Errorf("missed fullwidth obfuscated SSN")
	}
	if !hasCategory(eng.Scan("𝟺𝟷𝟸-𝟹𝟺-𝟻𝟼𝟽𝟾"), CatIdentity) {
		t.Errorf("missed math-monospace obfuscated SSN")
	}

	// URL-encoded Stripe key alongside stray "100%" (lossy percent decode must NOT abort!)
	if !hasCategory(eng.Scan("100% done key=sk%5Flive%5F99a8b7c6d5e4f3a2b1c0d9e8f7"), CatSecret) {
		t.Errorf("missed URL-encoded Stripe key alongside stray percent sign")
	}

	// Short 16-char base64-encoded SSN (11 bytes -> 16 base64 chars)
	b64SSN := base64.StdEncoding.EncodeToString([]byte("412-34-5678"))
	if !hasCategory(eng.Scan("blob: "+b64SSN), CatIdentity) {
		t.Errorf("missed 16-char base64-encoded SSN (%s)", b64SSN)
	}

	// URL-safe base64 secret
	b64Key := base64.RawURLEncoding.EncodeToString([]byte("STRIPE_KEY=sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7"))
	if !hasCategory(eng.Scan("payload: "+b64Key), CatSecret) {
		t.Errorf("missed URL-safe base64-encoded secret")
	}
}

func TestMergeNonOverlappingSpansUnionsPartialOverlaps(t *testing.T) {
	src := "alice@x.com Holdings LLC and next"
	in := []Finding{
		{RuleID: "email", Start: 0, End: 11, Value: src[0:11]},
		{RuleID: "entity", Start: 6, End: 24, Value: src[6:24]},
		{RuleID: "shadow", Start: -1, End: -1, FromShadow: true},
		{RuleID: "next", Start: 29, End: 33, Value: src[29:33]},
	}
	merged := MergeNonOverlappingSpans(in, src)
	if len(merged) != 2 {
		t.Fatalf("expected 2 merged spans, got %+v", merged)
	}
	if merged[0].Start != 0 || merged[0].End != 24 || merged[0].Value != "alice@x.com Holdings LLC" {
		t.Fatalf("partial overlap leaked head/tail: %+v", merged[0])
	}
	if !strings.EqualFold(merged[1].Value, "next") {
		t.Fatalf("unexpected second span: %+v", merged[1])
	}
}

// TestScanStillReturnsExcessShadowFindings pins the detector contract this
// fix relies on: Scan() keeps returning excess shadow findings for ALL
// categories (policy interpretation lives in the schema walker / proxy, not
// here). A future "fix it in the detector" change must fail here first.
func TestScanStillReturnsExcessShadowFindings(t *testing.T) {
	eng := NewEngine(nil, nil)

	cases := []struct {
		name string
		text string
		cat  string
	}{
		{"percent_encoded_email", "again jane.real%40acme.io end", CatPIIContact},
		{"percent_encoded_secret", "100% done key=sk%5Flive%5F" + "99a8b7c6d5e4f3a2b1c0d9e8f7", CatSecret},
	}
	for _, tc := range cases {
		findings := eng.Scan(tc.text)
		found := false
		for _, f := range findings {
			if f.Category == tc.cat && f.FromShadow {
				found = true
				if f.Start != -1 {
					t.Errorf("%s: shadow finding must carry Start=-1, got %+v", tc.name, f)
				}
			}
		}
		if !found {
			t.Errorf("%s: expected a FromShadow finding in category %q, got %+v", tc.name, tc.cat, findings)
		}
	}
}
