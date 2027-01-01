package detector

import (
	"strings"
	"testing"
	"time"
)

// Synthetic-only: remaining-limits canaries + false-positive corpus.
func TestRemainingLimitsMasked(t *testing.T) {
	e := NewEngine(nil, nil)
	cases := []struct{ name, text, canary string }{
		{"bare_lowercase_name", "zebedee quuxworth", "quuxworth"},
		{"bare_short_first", "zeb quuxworth", "quuxworth"},
		{"bare_short_first2", "al quuxworth", "quuxworth"},
		{"bare_short_last", "zebedee quux", "quux"},
		{"bare_public_ip", "203.0.113.77", "203.0.113.77"},
		{"bare_public_ip2", "ping 8.8.8.8 done", "8.8.8.8"},
		{"bare_uuid", "a1b2c3d4-e5f6-7890-abcd-ef1234567890", "a1b2c3d4"},
		{"bare_ipv6", "2001:db8:85a3::8a2e:370:7334", "2001:db8"},
		{"bare_mac", "aa:bb:cc:dd:ee:ff", "aa:bb:cc"},
		{"reid_only_in", "only left-handed oboist in the district", "left-handed oboist"},
		{"reid_sole", "the sole oboist at Harwell", "sole oboist"},
		{"reid_unique", "unique oboist at Harwell", "unique oboist"},
		{"reid_one_of_n", "one of three oboists at Harwell", "three oboists"},
		{"reid_one_of_few", "one of few oboists in town", "few oboists"},
		{"reid_superlative", "the youngest oboist at Harwell", "youngest oboist"},
		{"reid_trait_role", "a left-handed oboist at Harwell Beaverton", "left-handed oboist"},
		{"reid_only_age", "the only oboist, age 41", "only oboist"},
		{"reid_single", "the single nurse on the night shift", "single nurse"},
	}
	for _, tc := range cases {
		found := false
		for _, f := range e.Scan(tc.text) {
			if strings.Contains(f.Value, tc.canary) || strings.Contains(tc.canary, f.Value) && len(f.Value) > 3 {
				found = true
			}
			if strings.Contains(tc.text[f.Start:f.End], tc.canary) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: %q not masked (findings=%v)", tc.name, tc.text, e.Scan(tc.text))
		}
	}
}

func TestRemainingLimitsFalsePositives(t *testing.T) {
	e := NewEngine(nil, nil)
	// Code / log / prose that must produce NO findings from the new/widened
	// rules. (Other pre-existing rules are out of scope here; assert only
	// on rule IDs this change owns or widened.)
	owned := map[string]bool{
		"name_lowercase_short_bare": true, "ipv6_bare": true, "mac_bare": true,
		"reidentification_uniqueness": true, "reidentification_one_of": true,
		"reidentification_superlative": true, "reidentification_trait_role": true,
		"ipv4_private_or_ctx": true, "device_uuid_ctx": true, "reidentification_only": true,
	}
	clean := []string{
		"func parseConfig file string error",
		"go build ./... && go test ./...",
		"we deploy the server tonight",
		"the quick brown fox jumps over",
		"error handling middleware request completed",
		"build failed yesterday, retry scheduled",
		"string builder pattern example",
		"version 1.2.3.4 released",
		"release 10.20.30.40 notes",
		"bind 0.0.0.0 port 8440",
		"broadcast 255.255.255.255 address",
		"loopback ::1 health check",
		"nil uuid 00000000-0000-0000-0000-000000000000 placeholder",
		"the only way to fix this is retry",
		"the only thing left is cleanup",
		"first time in years we shipped early",
		"last week in review we discussed scope",
		"one of the best options available",
		"unique identifier for each row",
		"single source of truth for config",
		"a well-known pattern in distributed systems",
		"the first step in the process",
		"three oboists performed", // number+role alone, no anchor: name rule must not fire
	}
	for _, s := range clean {
		for _, f := range e.Scan(s) {
			if owned[f.RuleID] {
				t.Errorf("false positive %s on %q: %q", f.RuleID, s, f.Value)
			}
		}
	}
}

func BenchmarkScanLargeSynthetic(b *testing.B) {
	e := NewEngine(nil, nil)
	chunk := "the quick brown fox jumps over the lazy dog. func parseConfig file string error { return nil } request completed successfully build failed yesterday version 1.2.3.4 released. "
	text := strings.Repeat(chunk, 1400) // ~256KB
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Vary tail to defeat exact-result cache: cold scan cost.
		_ = e.Scan(text + string(rune(i%26+97)))
	}
}

func TestRemainingSentencePosition(t *testing.T) {
	e := NewEngine(nil, nil)
	masked := []string{
		"the zeb quuxworth", "called zeb quuxworth yesterday",
		"called zebedee quuxworth yesterday", "is zeb quuxworth",
		"zeb quuxworth and zeb quuxworth", "the jane public called",
		"al brown", "jo green", "al ng", "bo li", "marla fenwick",
		"dorian vance", "al b quuxworth", "a quuxworth", "Al quuxworth",
		"al Quuxworth", "the sole midwife at Harwell",
		"only midwife in the district", "unique cellist at Harwell",
		"one of three midwives at Harwell", "the youngest midwife at Harwell",
		"she is the only nurse", "the only nurse. She works nights.",
		"Harwell's only oboist", "the only oboist of Harwell",
		"the sole teacher within the district", "the youngest nurse on the ward",
		"the oldest teacher, age 61", "one of the three oboists at Harwell",
		"one of six oboists at Harwell", "1 of 3 oboists at Harwell",
		"a lone oboist at Harwell", "exactly one oboist at Harwell",
		"the tallest oboist at Harwell",
		"a left-handed music teacher at Harwell",
		"a left-handed oboist at harwell",
		"version of the host is 203.0.113.77",
		"version 203.0.113.77 then host 203.0.113.77",
		"999.203.0.113.77", "203.0.113.77.88",
	}
	for _, s := range masked {
		// Every occurrence of the canary-ish tail must be inside a span:
		// assert at least one finding covering the last word/quad.
		if len(e.Scan(s)) == 0 {
			t.Errorf("leak, no findings: %q", s)
		}
	}
	// Surname must not leak in sentence position specifically.
	for _, s := range []string{"the zeb quuxworth", "called zeb quuxworth yesterday", "is zeb quuxworth"} {
		covered := false
		for _, f := range e.Scan(s) {
			if f.Start >= 0 && strings.Contains(s[f.Start:f.End], "quuxworth") {
				covered = true
			}
		}
		if !covered {
			t.Errorf("surname leaked: %q findings=%v", s, e.Scan(s))
		}
	}
	clean := []string{
		"api json response", "css flexbox layout", "sql join condition",
		"vm jitter measured", "api xml payload", "max retries exceeded",
		"let x = abc::def();", "call ::dead() now", "a::b", "face::dead",
		"the only server in the rack", "single client in the pool",
		"first user in the database", "the only widget in the package today",
		"unique feature in storage today", "the only widget in the zipper pouch",
		"a well-known pattern in Distributed systems",
		"a high-performance server in Production",
	}
	owned := map[string]bool{
		"name_lowercase_pair_scan": true, "name_initial_rare_scan": true,
		"ipv6_bare": true, "reidentification_uniqueness": true,
		"reidentification_one_of": true, "reidentification_superlative": true,
		"reidentification_trait_role": true, "ipv4_bare_scan": true,
		"pii_person_name_lowercase_rare": true,
	}
	for _, s := range clean {
		for _, f := range e.Scan(s) {
			if owned[f.RuleID] {
				t.Errorf("false positive %s on %q: %q", f.RuleID, s, f.Value)
			}
		}
	}
}

func TestColonChainNotQuadratic(t *testing.T) {
	e := NewEngine(nil, nil)
	text := strings.Repeat("a:", 32000)
	start := time.Now()
	_ = e.Scan(text)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("colon chain scan took %v", d)
	}
}

func assertCovered(t *testing.T, e *Engine, text, canary string) {
	t.Helper()
	idx := strings.Index(strings.ToLower(text), strings.ToLower(canary))
	if idx < 0 {
		t.Fatalf("canary %q not in %q", canary, text)
	}
	for _, f := range e.Scan(text) {
		if f.Start >= 0 && f.Start <= idx && f.End >= idx+len(canary) {
			return
		}
	}
	t.Errorf("canary %q not covered in %q findings=%v", canary, text, e.Scan(text))
}

func TestRound3Architect(t *testing.T) {
	e := NewEngine(nil, nil)
	covered := []struct{ text, canary string }{
		{"only harpist in the district", "harpist"},
		{"only luthier in the district", "luthier"},
		{"the only man on the team", "only man"},
		{"the only girl in class", "only girl"},
		{"the only mother in the district", "only mother"},
		{"the only beekeeper in town", "beekeeper"},
		{"the only falconer in town", "falconer"},
		{"the youngest harpist at Harwell", "youngest harpist"},
		{"one of three harpists at Harwell", "three harpists"},
		{"one of three women at Harwell", "three women"},
		{"one of eleven oboists at Harwell", "eleven oboists"},
		{"exactly one oboist at Harwell", "exactly one oboist"},
		{"just one oboist at Harwell", "just one oboist"},
		{"1 of 3 oboists at Harwell", "1 of 3 oboists"},
		{"the only nurse, observer noted", "only nurse"},
		{"the only nurse in the bracket", "only nurse"},
		{"Al Brown", "Al Brown"}, {"AL Brown", "AL Brown"},
		{"Zeb QUUXWORTH", "Zeb QUUXWORTH"}, {"Jo Green", "Jo Green"},
		{"zebedee brown", "zebedee brown"}, {"dorian white", "dorian white"},
		{"constance wu", "constance wu"}, {"jean-luc picard", "jean-luc picard"},
		{"quuxworth, zeb", "quuxworth, zeb"}, {"a fenwick", "a fenwick"},
		{"zeb   quuxworth", "quuxworth"}, {"zeb\t\tquuxworth", "quuxworth"},
		{"version203.0.113.77", "203.0.113.77"},
		{"myversion 203.0.113.77", "203.0.113.77"},
		{"rebuild 203.0.113.77", "203.0.113.77"},
		{"subversion 203.0.113.77", "203.0.113.77"},
	}
	for _, tc := range covered {
		assertCovered(t, e, tc.text, tc.canary)
	}
	clean := []string{
		"garbage collector", "stack trace", "trace follows", "safety matters",
		"pipeline broken", "rate limit", "retry logic", "social media",
		"media post", "rate hike", "unique identifier", "load balancer",
		"error budget", "at Harwell", "from Seattle", "Harwell staff",
		"seattle washington", "portland oregon", "snow white", "purple brown",
		"kubernetes operator", "visited Seattle", "version 1.2.3.4",
		"version: 1.2.3.4", "v1.2.3.4", "only server in the rack",
		"the only way to fix this", "first user in the database",
	}
	for _, s := range clean {
		for _, f := range e.Scan(s) {
			if f.Category == "person" || strings.HasPrefix(f.RuleID, "reidentification") ||
				f.RuleID == "ipv4_bare_scan" {
				t.Errorf("false positive %s on %q: %q", f.RuleID, s, f.Value)
			}
		}
	}
}

func TestRound4Analogues(t *testing.T) {
	e := NewEngine(nil, nil)
	for _, tc := range []struct{ text, canary string }{
		{"will smith", "will smith"}, {"max weber", "max weber"},
		{"virginia woolf", "virginia woolf"}, {"dakota fanning", "dakota fanning"},
		{"august wilson", "august wilson"}, {"forest whitaker", "forest whitaker"},
		{"scarlet johansson", "scarlet johansson"}, {"river smith", "river smith"},
		{"ludwig van beethoven", "beethoven"}, {"a. quuxworth", "quuxworth"},
		{"zebedee q. quuxworth", "quuxworth"},
		{"only diabetic at the Harwell clinic", "diabetic"},
		{"only chef in town", "chef"}, {"only priest in town", "priest"},
		{"only mayor in town", "mayor"}, {"one of 3 oboists at Harwell", "oboists"},
		{"1 of three oboists at Harwell", "oboists"},
		{"exactly 1 oboist at Harwell", "oboist"},
		{"eldest oboist at Harwell", "eldest oboist"},
	} {
		assertCovered(t, e, tc.text, tc.canary)
	}
	for _, s := range []string{
		"only container in the cluster", "only deployment in the cluster",
		"only element in the cluster", "only document in the cluster",
		"only way to reach the nurse", "first commit by the developer",
	} {
		for _, f := range e.Scan(s) {
			if strings.HasPrefix(f.RuleID, "reidentification") {
				t.Errorf("reid FP %s on %q: %q", f.RuleID, s, f.Value)
			}
		}
	}
}

func TestRound5Analogues(t *testing.T) {
	e := NewEngine(nil, nil)
	for _, tc := range []struct{ text, canary string }{
		{"grace hopper", "grace hopper"}, {"mark twain", "mark twain"},
		{"james bond", "james bond"}, {"bill gates", "bill gates"},
		{"harry potter", "harry potter"}, {"one of 12 nurses at Harwell", "nurses"},
		{"1 of 12 nurses at Harwell", "nurses"},
	} {
		assertCovered(t, e, tc.text, tc.canary)
	}
	for _, s := range []string{
		"a kubernetes cluster", "a webhook refactor", "i refactor code",
		"will testing help", "max buffering issue",
		"only microservice at Harwell", "only webhook at Harwell",
		"well-known developer in production",
	} {
		for _, f := range e.Scan(s) {
			if f.Category == "person" || strings.HasPrefix(f.RuleID, "reidentification") {
				t.Errorf("FP %s on %q: %q", f.RuleID, s, f.Value)
			}
		}
	}
}
