package detector

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Synthetic-only coverage for the 2026-12-31 final-review H6 obfuscation
// analogues. Every value is invented. Span assertions check the finding
// covers the whole obfuscated value, not a decodable suffix.
func TestObfuscationVariantsSpanCoverage(t *testing.T) {
	eng := NewEngine(nil, nil)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	hx := func(s string) string { return hex.EncodeToString([]byte(s)) }

	cases := []struct {
		name    string
		text    string
		span    string // substring that must be fully covered by some finding (or shadow)
		ruleHas string
	}{
		{"email_bracket_at_dot", "reach jane [at] acme [dot] io today", "jane [at] acme [dot] io", "email_bracketed"},
		{"email_paren_at", "reach jane(at)acme.io today", "jane(at)acme.io", "email_bracketed"},
		{"email_bracket_at_plain_dot", "reach jane [at] acme.io today", "jane [at] acme.io", "email_bracketed"},
		{"email_paren_at_dot", "reach jane(at)acme(dot)io today", "jane(at)acme(dot)io", "email_bracketed"},
		{"email_brace", "reach jane {at} acme {dot} io today", "jane {at} acme {dot} io", "email_bracketed"},
		{"email_word_form", "reach jane.public at acme dot io today", "jane.public at acme dot io", "email_word_form"},
		{"b64_name", "contact " + b64("Jane Public") + " end", b64("Jane Public"), "b64:"},
		{"b64_email", "contact " + b64("jane.public@acme.io") + " end", b64("jane.public@acme.io"), "b64:"},
		{"b64_phone_dashed", "call " + b64("206-234-5678") + " end", b64("206-234-5678"), "b64:"},
		{"b64_phone_bare", "call " + b64("2062345678") + " end", b64("2062345678"), "b64:"},
		{"b64_phone_intl", "call " + b64("+1 206-234-5678") + " end", b64("+1 206-234-5678"), "b64:"},
		{"hex_name", "x " + hx("Jane Public") + " y", hx("Jane Public"), "hex_encoded_pii"},
		{"hex_phone", "x " + hx("206-234-5678") + " y", hx("206-234-5678"), "hex_encoded_pii"},
		{"hex_email", "x " + hx("jane.public@acme.io") + " y", hx("jane.public@acme.io"), "hex_encoded_pii"},
		{"mac_hyphen", "mac aa-bb-cc-dd-ee-ff end", "aa-bb-cc-dd-ee-ff", "mac_hyphen"},
		{"mac_dotted", "mac aabb.ccdd.eeff end", "aabb.ccdd.eeff", "mac_dotted"},
		{"uuid_unhyphenated", "id 550e8400e29b41d4a716446655440000 end", "550e8400e29b41d4a716446655440000", "uuid_unhyphenated"},
		{"ipv4_leading_zero", "ip 010.0.0.1 end", "010.0.0.1", "ipv4_bare_scan"},
		{"ipv4_hex_octet", "ip 0xcb.0.113.77 end", "0xcb.0.113.77", "ipv4_hex_octet"},
		{"phone_digit_stream", "call 2 0 6 2 3 4 5 6 7 8 now", "2 0 6 2 3 4 5 6 7 8", "phone_digit_stream"},
		{"phone_digit_spaced_1", "call 1 2 0 6 2 3 4 5 6 7 8 now", "1 2 0 6 2 3 4 5 6 7 8", "phone_digit_stream"},
		{"reid_one_of_digit_nurses", "one of 12 nurses at Harwell", "one of 12 nurses", ""},
		{"reid_1_of_digit_nurses", "1 of 12 nurses at Harwell", "1 of 12 nurses", ""},
		{"reid_one_of_digit_senior_nurses", "one of 12 senior nurses at Harwell", "one of 12 senior nurses", ""},
		{"reid_1_of_digit_senior_nurses", "1 of 12 senior nurses at Harwell", "1 of 12 senior nurses", ""},
		{"reid_exactly_1_nurse", "exactly 1 nurse on shift", "exactly 1 nurse", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := eng.Scan(tc.text)
			start := strings.Index(tc.text, tc.span)
			if start < 0 {
				t.Fatalf("span %q not in text", tc.span)
			}
			end := start + len(tc.span)
			covered := false
			ruleOK := tc.ruleHas == ""
			for _, f := range findings {
				if f.FromShadow {
					// Shadow (decoded) findings have no span; the walker
					// whole-value redacts, so presence is coverage.
					covered = true
				} else if f.Start <= start && f.End >= end {
					covered = true
				}
				if tc.ruleHas != "" && strings.Contains(f.RuleID, tc.ruleHas) {
					ruleOK = true
				}
			}
			if !covered {
				t.Errorf("no finding covers %q in %q; findings=%v", tc.span, tc.text, findings)
			}
			if !ruleOK {
				t.Errorf("no finding with rule containing %q; findings=%v", tc.ruleHas, findings)
			}
		})
	}
}

func TestPluralFoldNurses(t *testing.T) {
	if got := pluralFold("nurses"); got != "nurse" {
		t.Errorf("pluralFold(nurses) = %q, want nurse", got)
	}
	if !isPersonHead("nurses") {
		t.Error("isPersonHead(nurses) = false")
	}
}

// False-positive corpus: ordinary code/protocol shapes that must not
// produce findings from the new obfuscation rules.
func TestObfuscationVariantsFalsePositives(t *testing.T) {
	eng := NewEngine(nil, nil)
	newRules := []string{"email_bracketed", "email_word_form", "phone_digit_stream",
		"mac_hyphen", "mac_dotted", "uuid_unhyphenated", "ipv4_hex_octet", "hex_encoded_pii"}
	clean := []string{
		"meet at noon, dot the i's and cross the t's",
		"look at the array [at] index zero in the docs",
		"the function returns a value at runtime dot io is not a domain here",
		"md5 checksum d41d8cd98f00b204e9800998ecf8427e of empty input",
		"git commit deadbeefcafebabe1234567890abcdef12345678 merged",
		"sha256 abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		"version 1.2.3.4 released", "release: 01.02.03.04 notes",
		"color #aabbcc and a solid border",
		"hex example 48656c6c6f20576f726c64 decodes to a greeting",
		"call 1 2 3 4 5 6 7 8 9 0 for the menu", // not NANP-valid
	}
	for _, text := range clean {
		for _, f := range eng.Scan(text) {
			for _, r := range newRules {
				if f.RuleID == r {
					t.Errorf("FP: %q matched %s span %q", text, r, f.Value)
				}
			}
		}
	}
	// Assert the corpus is fully clean of every rule, not just the new
	// ones. (A hex-octet quad like 0x10.0.0.1 masks by design — that
	// shape is an IP representation, fail-closed.)
	for _, text := range clean {
		if fs := eng.Scan(text); len(fs) > 0 {
			t.Errorf("FP corpus %q produced findings %v", text, fs)
		}
	}
}
