package detector

import (
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/config"
)

// Synthetic-only round-6 detector coverage. Every value invented.

// An old DOB suffix joined to a dotted-version model prefix by
// underscore or dot (gpt-4.1_1984_07_19, gpt-4.1.1984.07.19) is
// still a DOB in ordinary text: the longer-number-run brake must not
// swallow a full four-digit-year YMD candidate, and the old year
// earns no dated-model exemption. The recent-year forms are dated
// model IDs and stay clean.
func TestRound6UnderscoreDotModelDateSuffix(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, tc := range []struct{ s, date string }{
		{"gpt-4.1_1984_07_19", "1984_07_19"},
		{"gpt-4.1.1984.07.19", "1984.07.19"},
		{"model gpt-4.1_1984_07_19 end", "1984_07_19"},
		{"use gpt-4.1.1984.07.19 please", "1984.07.19"},
		{"claude-3.5_1984_07_19", "1984_07_19"},
		{"claude-3.5.1984.07.19", "1984.07.19"},
	} {
		found := false
		for _, f := range eng.Scan(tc.s) {
			if f.RuleID == "identity_dob_bare" && f.Value == tc.date {
				found = true
			}
		}
		if !found {
			t.Errorf("underscore/dot model DOB %q missed: %v", tc.s, eng.Scan(tc.s))
		}
		if _, _, ok := DatedModelDateSpan(tc.s); ok {
			t.Errorf("old underscore/dot dated token %q wrongly exempt", tc.s)
		}
	}
	for _, s := range []string{
		"gpt-4.1_2025_04_14", "gpt-4.1.2025.04.14",
		"gpt-4.1-2025-04-14", "claude-3.5_2025_04_14",
		// Longer number runs that are not a YMD date stay clean.
		"release 01.02.03.04 notes", "1_7_19_84", "1_2_03",
		"version 1984.07.19", "version_1984_07_19",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("dated model / version shape %q dob FP: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{"gpt-4.1_2025_04_14", "gpt-4.1.2025.04.14"} {
		if _, _, ok := DatedModelDateSpan(s); !ok {
			t.Errorf("recent underscore/dot dated model %q lost exemption", s)
		}
	}
}

// Quote characters are slug separators too: a person pair or a
// configured custom entity joined by backtick, apostrophe, or
// double quote must not leak, while ordinary quoted prose, code
// spans, and contractions stay clean.
func TestRound6SlugQuoteSeparators(t *testing.T) {
	eng := NewEngine([]config.CustomEntity{
		{Value: "Zorblax Holdings", Category: "entity", Action: "redact"},
	}, nil)
	for _, sep := range []string{"`", "'", "\""} {
		for _, s := range []string{"jane" + sep + "public", "marcus" + sep + "webb"} {
			if !hasCategory(eng.Scan(s), "person") {
				t.Errorf("quote slug separator %q missed: %v", s, eng.Scan(s))
			}
		}
		if s := "zorblax" + sep + "holdings"; !hasCategory(eng.Scan(s), CatEntity) {
			t.Errorf("custom entity quote separator %q missed: %v", s, eng.Scan(s))
		}
	}
	// Curly forms of the same quote separators (shadow-normalized).
	for _, sep := range []string{"\u2018", "\u2019", "\u201c", "\u201d"} {
		if s := "jane" + sep + "public"; !hasCategory(eng.Scan(s), "person") {
			t.Errorf("curly quote slug %q missed: %v", s, eng.Scan(s))
		}
		if s := "zorblax" + sep + "holdings"; !hasCategory(eng.Scan(s), CatEntity) {
			t.Errorf("curly quote custom entity %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"don't do it", "it isn't ready", "O'Brien said hello",
		"don\u2019t do it", "\u201chello world\u201d",
		"`code` and `more code`", "'quoted words here'",
		"\"quoted words here\"", "zorblax`thing", "zorblax'thing",
		"hello`world", "what's new",
	} {
		if hasCategory(eng.Scan(s), "person") || hasCategory(eng.Scan(s), CatEntity) {
			t.Errorf("quoted prose %q FP: %v", s, eng.Scan(s))
		}
	}
}

// Bare DMY dates with a single-digit month (19.7.84, 19.7.1984)
// mask like their zero-padded forms; the first part cannot be a
// month, so the dotted version-shape brake does not apply. A
// single-digit month in YY-first form (84.7.19) stays a version
// shape, and version-labelled forms still pass.
func TestRound6BareDMYSingleDigitMonth(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"19.7.84", "19.7.1984", "19.07.84", "19.07.1984",
		"dob: 19.7.84", "born 19.7.1984",
	} {
		if !hasRule(eng.Scan(s), "dob") {
			t.Errorf("bare DMY DOB %q missed: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"84.7.19", "version 19.7.1984", "version 4.1.2025 released",
		"release 01.02.03.04 notes",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("version shape %q dob FP: %v", s, eng.Scan(s))
		}
	}
}

// Metasyntactic placeholder identifiers in a code call are not a
// person pair, while a real name pair inside the same punctuation
// still fires.
func TestRound6FooBarBazNotPerson(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"foo(bar,baz)", "foo(bar, baz)", "foo(bar)", "bar(baz,qux)",
		"foo(bar(baz))", "call foo(bar, baz) now",
	} {
		if hasCategory(eng.Scan(s), "person") {
			t.Errorf("placeholder code %q person FP: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{"jane(public)", "foo(marcus,webb)", "marcus(webb,foo)"} {
		if !hasCategory(eng.Scan(s), "person") {
			t.Errorf("name pair in call punctuation %q missed: %v", s, eng.Scan(s))
		}
	}
}
