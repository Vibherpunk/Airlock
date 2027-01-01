package detector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Synthetic-only architect round-4 detector coverage. Every value invented.

func pinDOBNow(t *testing.T, y int, m time.Month, d int) {
	t.Helper()
	old := dobNow
	dobNow = func() time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { dobNow = old })
}

func hasRule(fs []Finding, substr string) bool {
	for _, f := range fs {
		if strings.Contains(f.RuleID, substr) {
			return true
		}
	}
	return false
}

func TestArchitectDOBDynamicBound(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"born 1984-07-19", "born 1900-01-01", "date 2026-12-31",
		"date 12/31/26", "date 01/01/27", // 1927 via dynamic pivot
		"date 12/31/99", "July 19, 1984", "DOB: 1984-07-19",
	} {
		if !hasRule(eng.Scan(s), "dob") {
			t.Errorf("DOB %q produced no dob finding: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"born 1899-12-31", "event 2027-01-01", "July 19, 2027",
		"DOB: 2027-01-15", "DOB: 1899-01-15",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("non-DOB date %q produced dob finding: %v", s, eng.Scan(s))
		}
	}
	// Rolling bound: in mid-2028, 2027 is a plausible DOB year, a
	// future date later in 2028 is not, and the 2-digit pivot moves.
	pinDOBNow(t, 2028, time.June, 15)
	eng = NewEngine(nil, nil)
	for _, s := range []string{"born 2027-01-15", "date 06/15/28", "date 01/01/29"} {
		if !hasRule(eng.Scan(s), "dob") {
			t.Errorf("2028 DOB %q produced no dob finding: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{"event 2028-06-16", "event 06/16/28", "event 2029-01-01"} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("2028 future date %q produced dob finding: %v", s, eng.Scan(s))
		}
	}
}

func TestArchitectDOBCacheDateRollover(t *testing.T) {
	// Large text exercises the scan cache; the cached result must not
	// outlive the calendar date the DOB bound was computed on.
	text := strings.Repeat("the quick brown fox jumps over the lazy dog. ", 4) +
		"event 2027-01-01 end"
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	if hasRule(eng.Scan(text), "dob") {
		t.Fatalf("future date masked in 2026")
	}
	pinDOBNow(t, 2027, time.January, 2)
	if !hasRule(eng.Scan(text), "dob") {
		t.Errorf("cached scan hid DOB after date rollover")
	}
}

func TestArchitectModelDateExemptionUnified(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"gpt-4-2020-01-01", "gpt-4.1-2025-04-14", "o3-2025-04-16",
		"claude-sonnet-4-20250514", "anthropic.claude-3-5-sonnet-20241022-v1:0",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("dated model %q produced dob finding: %v", s, eng.Scan(s))
		}
		if _, _, ok := DatedModelDateSpan(s); !ok {
			t.Errorf("DatedModelDateSpan(%q) not exempt", s)
		}
	}
	for _, s := range []string{
		"gpt-4-2019-01-01",     // suffix year before 2020 floor
		"x-2025-04-14",         // prefix too short / no digit-sep structure
		"gpt-2025-04-14",       // single bare word prefix
		"ernie-2025-04-14",     // single bare word prefix
		"dob-2025-04-14",       // label prefix
		"patient-1-2025-04-14", // label segment
		"claude-jane-public-20250514",
		"jane-public-2025-04-14",
	} {
		if !hasRule(eng.Scan(s), "dob") && !hasRule(eng.Scan(s), "person") &&
			!hasRule(eng.Scan(s), "slug") {
			t.Errorf("non-model dated token %q produced no finding: %v", s, eng.Scan(s))
		}
		if _, _, ok := DatedModelDateSpan(s); ok {
			t.Errorf("DatedModelDateSpan(%q) wrongly exempt", s)
		}
	}
	// Rolling current-7 floor: in 2028 the 2020 suffix ages out.
	pinDOBNow(t, 2028, time.June, 15)
	eng = NewEngine(nil, nil)
	if !hasRule(eng.Scan("gpt-4-2020-01-01"), "dob") {
		t.Errorf("2020 model suffix should age out by 2028")
	}
	if hasRule(eng.Scan("gpt-4-2021-01-01"), "dob") {
		t.Errorf("2021 model suffix should stay exempt in 2028")
	}
}

func TestArchitectDigitStreamSeparators(t *testing.T) {
	eng := NewEngine(nil, nil)
	seps := []string{" ", "\t", "-", ".", "_", "/", "\\", "|", ":", ";", ",",
		"(", ")", "[", "]", "{", "}", "+", "~", "*"}
	join := func(groups []string, sep string) string {
		return strings.Join(groups, sep)
	}
	for _, sep := range seps {
		// Bracket separators only make sense paired around a group;
		// the digit-stream grammar still accepts them as separators.
		ssnGrouped := join([]string{"412", "34", "5678"}, sep)
		if sep == "(" || sep == "[" || sep == "{" {
			ssnGrouped = "412" + sep + "34" + map[string]string{"(": ")", "[": "]", "{": "}"}[sep] + "5678"
		}
		if !hasRule(eng.Scan("id "+ssnGrouped+" end"), "ssn") {
			t.Errorf("SSN grouped sep %q (%q) missed", sep, ssnGrouped)
		}
		ssnDigits := join(strings.Split("412345678", ""), sep)
		if !hasRule(eng.Scan("id "+ssnDigits+" end"), "ssn") {
			t.Errorf("SSN digit-stream sep %q (%q) missed", sep, ssnDigits)
		}
		phoneGrouped := join([]string{"206", "234", "5678"}, sep)
		if sep == "(" || sep == "[" || sep == "{" {
			phoneGrouped = sep + "206" + map[string]string{"(": ")", "[": "]", "{": "}"}[sep] + "234-5678"
		}
		if !hasRule(eng.Scan("call "+phoneGrouped+" now"), "phone") {
			t.Errorf("phone grouped sep %q (%q) missed", sep, phoneGrouped)
		}
		phoneDigits := join(strings.Split("2062345678", ""), sep)
		if !hasRule(eng.Scan("call "+phoneDigits+" now"), "phone") {
			t.Errorf("phone digit-stream sep %q (%q) missed", sep, phoneDigits)
		}
	}
	// Mixed separators and country code.
	for _, s := range []string{
		"412|34:5678", "412;34,5678", "call +1|206|234|5678 now",
		"call 1:206:234:5678 now", "call [206]234~5678 now",
	} {
		if len(eng.Scan(s)) == 0 {
			t.Errorf("mixed digit stream %q missed", s)
		}
	}
	// Validators still gate: invalid SSN area, fictional phone,
	// longer digit stream, clock time, thousands grouping.
	for _, s := range []string{
		"id 666|12|3456 end", "call 206|555|0100 now",
		"id 4|1|2|3|4|5|6|7|8|9|0 end", "time 12:34:56 end",
		"total 412,345,678 units",
	} {
		if hasRule(eng.Scan(s), "ssn_digit_stream") ||
			hasRule(eng.Scan(s), "phone_digit_stream") {
			t.Errorf("digit-stream FP %q: %v", s, eng.Scan(s))
		}
	}
}

func TestArchitectSlugAndReversedPunctuation(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"jane:public", "jane;public", "jane|public", "jane~public",
		"jane__public", "jane::public", "marcus:webb", "marcus;webb",
		"Public; Jane", "Public: Jane", "Public/Jane", "Public-Jane",
		"Public (Jane)", "Public;Jane", "Public:Jane", "Smith; John",
		"Quuxworth; Zebedee",
	} {
		if len(eng.Scan(s)) == 0 {
			t.Errorf("slug/reversed %q missed", s)
		}
	}
	for _, s := range []string{
		"content-type", "tool_choice", "credit-card", "date-time",
		"paris-france", "qwen/qwen", "minimax/minimax",
		"Paris; France", "Paris: France", "Paris (France)",
		"Result: Reply", "Chapter: Introduction", "Note; Something",
	} {
		if hasRule(eng.Scan(s), "person") || hasRule(eng.Scan(s), "slug") {
			t.Errorf("slug/reversed FP %q: %v", s, eng.Scan(s))
		}
	}
}

func TestArchitectPlacePairs(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"Paris, France", "Paris France", "London, England",
		"Berlin, Germany", "Tokyo, Japan", "Sydney, Australia",
		"Toronto, Canada", "Austin, Texas", "meeting in Paris, France tomorrow",
	} {
		if hasRule(eng.Scan(s), "person") {
			t.Errorf("place pair FP %q: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{"Paris Hilton", "Sydney Smith", "Public, Jane"} {
		if !hasRule(eng.Scan(s), "person") {
			t.Errorf("person %q missed: %v", s, eng.Scan(s))
		}
	}
}

func TestArchitectWordEmailTLDAndSubdomain(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"jane at acme dot guru", "jane at acme dot club",
		"jane at acme dot zone", "jane at acme dot investments",
		"jane at mail dot acme dot club",
		"jane.public at sub dot acme dot investments",
		"jane at acme dot co dot uk",
		"jane.public at acme dot technology",
	} {
		if !hasRule(eng.Scan(s), "email_word_form") {
			t.Errorf("word email %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"meet at noon dot museum", "look at this dot com",
		"jane at example dot com", "the cat at home dot com",
	} {
		if hasRule(eng.Scan(s), "email_word_form") {
			t.Errorf("word email FP %q: %v", s, eng.Scan(s))
		}
	}
}

func TestArchitectHexDecodedForms(t *testing.T) {
	eng := NewEngine(nil, nil)
	hexOf := func(s string) string { return fmt.Sprintf("%x", s) }
	for _, plain := range []string{
		"jane-public", "jane_public", "jane:public", "206_234_5678",
		"412_34_5678", "jane at acme dot io",
		"jane at mail dot acme dot guru", "1984-07-19", "07/19/1984",
		"Jane Public", "jane.public@acme.io",
	} {
		if !hasRule(eng.Scan("blob "+hexOf(plain)+" end"), "hex_encoded") {
			t.Errorf("hex %q missed", plain)
		}
	}
	for _, plain := range []string{
		"content-type", "tool_choice", "credit-card", "date-time",
		"Hello World", "gpt-4-2025-04-14", "archive-tar",
	} {
		if hasRule(eng.Scan("blob "+hexOf(plain)+" end"), "hex_encoded") {
			t.Errorf("hex FP %q: %v", plain, eng.Scan(hexOf(plain)))
		}
	}
}

func TestArchitectPercentDepth(t *testing.T) {
	eng := NewEngine(nil, nil)
	enc := "Jane%20Public"
	for depth := 1; depth <= 6; depth++ {
		if len(eng.Scan("name "+enc+" end")) == 0 {
			t.Errorf("percent depth %d (%q) missed", depth, enc)
		}
		enc = strings.ReplaceAll(enc, "%", "%25")
	}
	if len(eng.Scan("progress 100%2520done today")) != 0 {
		// Not a hard failure class: only assert no person finding.
		if hasRule(eng.Scan("progress 100%2520done today"), "person") {
			t.Errorf("percent prose FP")
		}
	}
}

func TestArchitectMACAdjacentLabelBrake(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"commit abc123def456", "git show abc123def456",
		"container abc123def456", "container id abc123def456",
		"image abc123def456", "image digest abc123def456",
		"build abc123def456", "build id: abc123def456",
		"etag abc123def456", `etag: "abc123def456"`,
		"md5 abc123def456", "snapshot abc123def456",
		"snapshot id abc123def456", "sha256 abc123def456",
		"the commit abc123def456 was merged",
	} {
		if hasRule(eng.Scan(s), "mac_nosep") {
			t.Errorf("adjacent-label hash FP %q: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"device abc123def456 end",
		"commit abc123def456 and deadbeefcafe",
		"the commit history mentions abc123def456",
		"snapshot of the abc123def456 volume",
		"mac abc123def456 end",
	} {
		if !hasRule(eng.Scan(s), "mac_nosep") {
			t.Errorf("unlabelled 12-hex %q missed: %v", s, eng.Scan(s))
		}
	}
}
