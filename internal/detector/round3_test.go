package detector

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Synthetic-only round-3 analogues. Every value invented.

func TestRound3LeaksCovered(t *testing.T) {
	eng := NewEngine(nil, nil)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	hx := func(s string) string { return hex.EncodeToString([]byte(s)) }
	cases := []struct{ name, text, span string }{
		{"slug_model_prefix", "model claude-jane-public-20250514 end", "jane-public"},
		{"slug_mime_x", "type application/x-marcus-webb end", "marcus-webb"},
		{"slug_mime_vnd", "type image/vnd.jane-public end", "jane-public"},
		{"slug_type_x", "type x-marcus-webb end", "marcus-webb"},
		{"slug_plus", "name=jane+public end", "jane+public"},
		{"slug_underscore_window", "id foo_jane_public end", "jane_public"},
		{"word_email_technology", "reach jane.public at acme dot technology today", "jane.public at acme dot technology"},
		{"word_email_photography", "reach jane at acme dot photography today", "jane at acme dot photography"},
		{"word_email_international", "reach jane.public at acme dot international today", "jane.public at acme dot international"},
		{"double_percent", "name Jane%2520Public end", "Jane%2520Public"},
		{"triple_percent", "name Jane%252520Public end", "Jane%252520Public"},
		{"comma_reversed", "Public, Jane attended", "Public, Jane"},
		{"comma_reversed_nospace", "Public,Jane attended", "Public,Jane"},
		{"comma_reversed_lower", "public, jane attended", "public, jane"},
		{"phone_digit_dot_groups", "call 2 0 6 . 2 3 4 . 5 6 7 8 now", "2 0 6 . 2 3 4 . 5 6 7 8"},
		{"phone_paren_spaced", "call ( 2 0 6 ) 2 3 4 - 5 6 7 8 now", "( 2 0 6 ) 2 3 4 - 5 6 7 8"},
		{"phone_paren_spaced_grouped", "call ( 2 0 6 ) 234-5678 now", "( 2 0 6 ) 234-5678"},
		{"phone_paren_rest_spaced", "call (206) 2 3 4 5 6 7 8 now", "(206) 2 3 4 5 6 7 8"},
		{"phone_underscore", "call 206_234_5678 now", "206_234_5678"},
		{"phone_underscore_cc", "call +1_206_234_5678 now", "+1_206_234_5678"},
		{"phone_digit_underscore", "call 2_0_6_2_3_4_5_6_7_8 now", "2_0_6_2_3_4_5_6_7_8"},
		{"phone_mixed_sep", "call 206.234_5678 now", "206.234_5678"},
		{"phone_paren_underscore", "call (206)234_5678 now", "(206)234_5678"},
		{"phone_digit_slash", "call 2/0/6/2/3/4/5/6/7/8 now", "2/0/6/2/3/4/5/6/7/8"},
		{"hex_b64_email", "x " + hx(b64("jane.public@acme.io")) + " y", hx(b64("jane.public@acme.io"))},
		{"hex_b64_name", "x " + hx(b64("Jane Public")) + " y", hx(b64("Jane Public"))},
		{"hex_b64_ssn", "x " + hx(b64("412-34-5678")) + " y", hx(b64("412-34-5678"))},
		{"hex_hex_email", "x " + hx(hx("jane.public@acme.io")) + " y", hx(hx("jane.public@acme.io"))},
		{"b64_hex_email", "x " + b64(hx("jane.public@acme.io")) + " y", b64(hx("jane.public@acme.io"))},
		{"mac_bare_still_masks", "device abc123def456 end", "abc123def456"},
		{"mac_label_masks", "mac abc123def456 end", "abc123def456"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := eng.Scan(tc.text)
			start := strings.Index(tc.text, tc.span)
			if start < 0 {
				t.Fatalf("span %q not in %q", tc.span, tc.text)
			}
			end := start + len(tc.span)
			covered := false
			for _, f := range findings {
				if f.FromShadow || (f.Start <= start && f.End >= end) {
					covered = true
				}
			}
			// Overlapping slug windows merge in the walker; at detector
			// level require the union of direct spans to cover the span.
			if !covered {
				merged := MergeNonOverlappingSpans(findings, tc.text)
				for _, f := range merged {
					if f.Start <= start && f.End >= end {
						covered = true
					}
				}
			}
			if !covered {
				t.Errorf("no finding covers %q in %q; findings=%v", tc.span, tc.text, findings)
			}
		})
	}
}

func TestRound3FalsePositives(t *testing.T) {
	eng := NewEngine(nil, nil)
	clean := []string{
		"gpt-4.1-2025-04-14",
		"o3-2025-04-16",
		"claude-sonnet-4-20250514",
		"claude-3-5-sonnet-20241022",
		"anthropic.claude-3-5-sonnet-20241022-v1:0",
		"openai/gpt-4o-2024-08-06",
		"muse-spark-1.3-contributor",
		"qwen3-coder-30b",
		"gemini-3-pro-preview",
		"commit abc123def456",
		"commit deadbeefcafe",
		"git show abc123def456",
		"sha abc123def456 verified",
		"SELECT * FROM t ORDER BY x DESC LIMIT 10",
		"ORDER BY DESC LIMIT",
		"SELECT name FROM users WHERE id = 1 GROUP BY name HAVING COUNT(*) > 1",
		"archive.tar.gz",
		"download archive.tar.gz now",
		"the archive.tar.gz file",
		"open report.pdf today",
		"content-type application/json",
		"media-type image/png",
		"user-name and first-name fields",
		"tool-choice function-call max-tokens",
		"meet at noon dot technology",
		"look at the array dot length property",
		"version 4.1.2025 released",
	}
	for _, text := range clean {
		if fs := eng.Scan(text); len(fs) > 0 {
			t.Errorf("FP: %q produced findings %v", text, fs)
		}
	}
	// DOB still masks outside a model token.
	for _, text := range []string{"born 1984-07-19 in Ohio", "dob-1984-07-19", "patient-1984-07-19"} {
		if fs := eng.Scan(text); len(fs) == 0 {
			t.Errorf("DOB %q produced no findings", text)
		}
	}
}
