package detector

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/config"
)

// Synthetic-only round-5 detector coverage. Every value invented.

func TestRound5SlugSeparatorsAndBrakes(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, sep := range []string{`\`, "=", "&", "#", "@", "*"} {
		for _, s := range []string{"jane" + sep + "public", "marcus" + sep + "webb"} {
			if !hasRule(eng.Scan(s), "slug") && !hasCategory(eng.Scan(s), "person") {
				t.Errorf("slug separator %q missed: %v", s, eng.Scan(s))
			}
		}
	}
	// Separator with surrounding spaces (mime parameter boundary).
	for _, s := range []string{"jane; public", "application/x-jane;public", "application/x-jane; public"} {
		if len(eng.Scan(s)) == 0 {
			t.Errorf("segment-boundary slug %q missed", s)
		}
	}
	// Legit Office mime and unknown zorblax-thing vocabulary pass.
	for _, s := range []string{
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"application/vnd.openxmlformats-officedocument.presentationml.presentation",
		"application/vnd.ms-excel.sheet.macroenabled.12",
		"application/x-zorblax-thing", "application/vnd.zorblax-thing",
		"application/vnd.zorblax.thing", "zorblax-thing", "zorblax thing",
		"content-type", "credit-card", "date-time",
	} {
		if hasCategory(eng.Scan(s), "person") {
			t.Errorf("legit vocabulary %q person FP: %v", s, eng.Scan(s))
		}
	}
}

func TestRound5CustomEntitySlug(t *testing.T) {
	eng := NewEngine([]config.CustomEntity{
		{Value: "Zorblax Holdings", Category: "entity", Action: "redact"},
	}, nil)
	for _, s := range []string{
		"zorblax-holdings", "zorblax_holdings", "zorblax.holdings",
		"zorblax/holdings", `zorblax\holdings`, "zorblax=holdings",
		"zorblax&holdings", "zorblax#holdings", "zorblax@holdings",
		"zorblax*holdings", "zorblax;holdings", "zorblaxHoldings",
		"application/x-zorblax-holdings", "x-zorblax-holdings-v2",
	} {
		if !hasCategory(eng.Scan(s), CatEntity) {
			t.Errorf("custom entity slug %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{"zorblax-thing", "zorblax", "holdings", "myzorblax-holdings"} {
		if hasCategory(eng.Scan(s), CatEntity) {
			t.Errorf("custom entity FP %q: %v", s, eng.Scan(s))
		}
	}
}

func TestRound5WordEmailTLDs(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, tld := range []string{
		"zip", "mov", "ing", "phd", "foo", "meme", "prof",
		"art", "boo", "cab", "contact", "ltd", "app", "dev",
		"xyz", "online", "site", "tech", "store", "blog", "news",
	} {
		s := "jane at acme dot " + tld
		if !hasRule(eng.Scan(s), "email_word_form") {
			t.Errorf("word email TLD %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"meet at noon dot museum", "look at this dot com",
		"jane at example dot com", "the cat at home dot com",
		"look at the array dot length property",
	} {
		if hasRule(eng.Scan(s), "email_word_form") {
			t.Errorf("word email FP %q: %v", s, eng.Scan(s))
		}
	}
}

func TestRound5HexDecodedFullRescan(t *testing.T) {
	eng := NewEngine([]config.CustomEntity{
		{Value: "Zorblax Holdings", Category: "entity", Action: "redact"},
	}, nil)
	hx := func(s string) string { return hex.EncodeToString([]byte(s)) }
	for _, plain := range []string{
		"jane [at] acme [dot] io", "jane(at)acme.io",
		"Public, Jane", "public, jane", "Jane Public",
		"jane at acme dot zip", "zorblax-holdings",
		"dob 7-19-84", "7.19.84", "jane\\public",
	} {
		if !hasRule(eng.Scan("blob "+hx(plain)+" end"), "hex_encoded") {
			t.Errorf("hex decoded %q missed: %v", plain, eng.Scan(hx(plain)))
		}
	}
	for _, plain := range []string{
		"hello world", "Hello World", "content-type",
		"the quick brown fox", "credit-card", "archive-tar",
	} {
		if hasRule(eng.Scan("blob "+hx(plain)+" end"), "hex_encoded") {
			t.Errorf("hex FP %q: %v", plain, eng.Scan(hx(plain)))
		}
	}
}

func TestRound5ModelDateLabelsAndDOBForms(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"user-1-2025-04-14", "account-1-2025-04-14",
		"customer1-2025-04-14", "patient1-2025-04-14",
		"dob1-2025-04-14", "user1-2025-04-14", "account1-2025-04-14",
	} {
		if _, _, ok := DatedModelDateSpan(s); ok {
			t.Errorf("labelled dated token %q wrongly exempt", s)
		}
		if !hasRule(eng.Scan(s), "dob") {
			t.Errorf("labelled dated token %q produced no dob finding: %v", s, eng.Scan(s))
		}
	}
	if _, _, ok := DatedModelDateSpan("gpt-4.1-2025-04-14"); !ok {
		t.Errorf("legit dated model lost exemption")
	}
	for _, s := range []string{
		"7-19-84", "7.19.84", "07-19-84", "07.19.84",
		"dob: 7.19.84", "born 7-19-84",
	} {
		if !hasRule(eng.Scan(s), "dob") {
			t.Errorf("DOB form %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"baidu/ernie-4.5-21b-a3b", "meta-llama/llama-3.3-70b-instruct",
		"release: 01.02.03.04 notes", "version 4.1.2025 released",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("version shape %q dob FP: %v", s, eng.Scan(s))
		}
	}
}

// Class-5 held-outs: dotted-version prefix swallowing an old DOB,
// punctuation slug separators, non-lexicon word-email local, and
// dotted/YY-first/underscore/spaced DOB forms with FP brakes.

func TestClass5DottedVersionDOBOverlapRetry(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"gpt-4.1-1984-07-19", "claude-3.5-1984-07-19",
		"llama-3.3-1984-07-19", "ernie-4.5-1984-07-19",
		"qwen2.5-1984-07-19", "gpt-4.1-mini-1984-07-19",
		"model gpt-4.1-1984-07-19 end",
		"use gpt-4.1-1984-07-19 please",
	} {
		found := false
		for _, f := range eng.Scan(s) {
			if f.RuleID == "identity_dob_bare" && f.Value == "1984-07-19" {
				found = true
			}
		}
		if !found {
			t.Errorf("dotted-version DOB %q missed: %v", s, eng.Scan(s))
		}
	}
	// Legit dated models and version shapes stay clean: the overlap
	// retry finds the recent date suffix and the model-date
	// exemption still applies.
	for _, s := range []string{
		"gpt-4.1-2025-04-14", "claude-3.5-2025-04-14",
		"baidu/ernie-4.5-21b-a3b", "meta-llama/llama-3.3-70b-instruct",
		"version 4.1.2025 released",
		// A DOB window glued inside a longer digit run is not a DOB,
		// even after an overlapping rejected candidate.
		"4.1-11984-07-19",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("version/model shape %q dob FP: %v", s, eng.Scan(s))
		}
	}
	// Offset-aware brakes: the same dotted date under a version
	// label passes, the labeled occurrence after it still masks.
	if !hasRule(eng.Scan("version 1984.07.19 and dob 1984.07.19"), "dob") {
		t.Errorf("second dotted DOB occurrence missed")
	}
	if hasRule(eng.Scan("version 1984.07.19 only"), "dob") {
		t.Errorf("version-labelled dotted date dob FP")
	}
}

func TestClass5SlugPunctuationSeparators(t *testing.T) {
	eng := NewEngine([]config.CustomEntity{
		{Value: "Zorblax Holdings", Category: "entity", Action: "redact"},
	}, nil)
	for _, sep := range []string{",", "(", ")", "[", "]", "{", "}", "<", ">", "!", "?", "%", "^", "$"} {
		for _, s := range []string{"jane" + sep + "public", "marcus" + sep + "webb"} {
			if !hasRule(eng.Scan(s), "slug") && !hasCategory(eng.Scan(s), "person") {
				t.Errorf("slug separator %q missed: %v", s, eng.Scan(s))
			}
		}
		if s := "zorblax" + sep + "holdings"; !hasCategory(eng.Scan(s), CatEntity) {
			t.Errorf("custom entity separator %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"hello, world", "foo(bar)", "zorblax,thing", "zorblax(thing)",
		"List<String>", "Map<Key,Value>", "content-type", "credit-card",
		"application/vnd.zorblax-thing", "what? really!",
		"$100 and 100% sure", "array[0]", "x < y",
	} {
		if hasCategory(eng.Scan(s), "person") {
			t.Errorf("punctuation vocabulary %q person FP: %v", s, eng.Scan(s))
		}
	}
}

func TestClass5MarcusWordEmail(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"marcus at acme dot io",
		"marcus at mail dot acme dot io",
		"marcus at acme dot guru",
		"webb at acme dot io",
		"zorblax at acme dot io",
	} {
		if !hasRule(eng.Scan(s), "email_word_form") {
			t.Errorf("word email %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"meet at noon dot museum", "look at this dot com",
		"the cat at home dot com", "support at acme dot io",
		"info at acme dot io", "hello at acme dot io",
		"jane at example dot com",
	} {
		if hasRule(eng.Scan(s), "email_word_form") {
			t.Errorf("word email FP %q: %v", s, eng.Scan(s))
		}
	}
}

func TestClass5DOBFormsAndBrakes(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"1984.07.19", "19.07.1984", "19/07/1984", "19-07-1984",
		"84-07-19", "84.07.19", "84/07/19",
		"7_19_84", "07_19_1984", "19_07_1984", "1984_07_19",
		"7 19 84", "7 19 1984",
		"dob: 19.07.1984", "dob 1984.07.19", "dob 84-07-19",
		"dob 7_19_84", "dob 7 19 84", "born 7 19 84",
		"born 19.07.1984", "date_of_birth: 7_19_84", "dob_7_19_84",
		"patient dob is 7 9 84",
	} {
		if !hasRule(eng.Scan(s), "dob") {
			t.Errorf("DOB form %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"version 1984.07.19", "version 4.1.2025 released",
		"release 01.02.03.04 notes",
		"build 84-07-19", "section 84-07-19", "id 84-07-19",
		"order 7 19 84 items", "page 7 19 84", "7 19 84 items",
		"1 2 03", "1_2_03", "version_7_19_84", "v4_1_2025",
		"baidu/ernie-4.5-21b-a3b", "meta-llama/llama-3.3-70b-instruct",
		"1984.07.19T12:00:00",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("DOB brake shape %q dob FP: %v", s, eng.Scan(s))
		}
	}
}
