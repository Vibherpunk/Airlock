package detector

import (
	"testing"
	"time"
)

// Synthetic-only round-7 detector coverage. Every value invented.

// Single-digit and mixed-separator DOBs mask like their
// zero-padded consistent-separator forms: DMY/MDY with a
// single-digit month (19_7_1984, 7.19.1984), YMD with a
// single-digit month or day (1984_7_19, 1984.7.19,
// 1984_7_9), and mixed separators (1984-07_19, 19_7-1984),
// bare and as an old suffix on a dotted-version model prefix
// (gpt-4.1_1984_7_19, gpt-4.1.19.7.1984). The old year earns
// no dated-model exemption in any of these shapes.
func TestRound7SingleDigitMixedSepDOB(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"19_7_1984", "7_19_1984", "7.19.1984", "19/7/1984",
		"1984_7_19", "1984.7.19", "1984-7-19", "1984/7/19",
		"1984_07_9", "1984.07.9", "1984_7_9", "1984-7-9",
		"1984-07_19", "1984_07-19", "1984.07_19", "1984_07.19",
		"1984-07.19", "1984.07-19", "1984/07_19", "1984_07/19",
		"1984-7_19", "1984_7-19",
		"19-7_1984", "19_7-1984", "19.7_1984", "19_7.1984",
		"7-19_1984", "7_19-1984",
		"born 19_7_1984 in Ohio", "use 1984-07_19 please",
		"1984-07 19", "19_7 1984", "1984 7 19",
		"gpt-4.1_1984_7_19", "gpt-4.1.1984.7.19",
		"gpt-4.1-1984-7-19", "gpt-4.1_19_7_1984",
		"gpt-4.1-19_7_1984", "gpt-4.1.19.7.1984",
		"gpt-4.1_7_19_1984", "gpt-4.1.7.19.1984",
		"gpt-4.1-1984-07_19", "gpt-4.1_1984-07-19",
		"gpt-4.1.1984-07_19", "claude-3.5_1984_7_19",
		// Bare recent dates still mask; only a model-like
		// prefix earns the dated-model exemption.
		"2025_4_14", "2025.4.14", "2025-4-14",
		"user-1-2025-4-14", "dob-2025-4-14",
		"jane-public-2025-4-14", "gpt-4-2019-1-1",
	} {
		if !hasRule(eng.Scan(s), "dob") {
			t.Errorf("single-digit/mixed DOB %q missed: %v", s, eng.Scan(s))
		}
		if _, _, ok := DatedModelDateSpan(s); ok {
			t.Errorf("old/labelled dated token %q wrongly exempt", s)
		}
	}
}

// Recent single-digit and mixed-separator dated model IDs pass
// exactly like their zero-padded forms, and the exemption span
// covers the whole suffix.
func TestRound7RecentSingleDigitDatedModelPasses(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"gpt-4.1_2025_4_14", "gpt-4.1.2025.4.14",
		"gpt-4.1-2025-4-14", "gpt-4.1-2025_4_14",
		"gpt-4.1-2025-04_14", "gpt-4.1_2025-04-14",
		"gpt-4.1_2025_04_14_mini", "claude-sonnet-4-2025-4-14",
		"openai/gpt-4.1-2025-4-14", "use gpt-4.1_2025_4_14 please",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("recent dated model %q dob FP: %v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"gpt-4.1_2025_4_14", "gpt-4.1.2025.4.14",
		"gpt-4.1-2025-4-14", "gpt-4.1-2025_04-14",
	} {
		ds, de, ok := DatedModelDateSpan(s)
		if !ok || s[ds:de] == "" || ds <= 0 {
			t.Errorf("recent dated model %q lost exemption: %d %d %v", s, ds, de, ok)
		}
	}
}

// Version shapes and version labels still pass: both-single
// year-last forms (v4_1_2025, 4.1.2025) and dotted/underscore
// or mixed forms under a version/build/release label. A DOB
// label still masks the both-single shape.
func TestRound7VersionShapesAndLabelsPass(t *testing.T) {
	pinDOBNow(t, 2026, time.December, 31)
	eng := NewEngine(nil, nil)
	for _, s := range []string{
		"v4_1_2025", "4_1_2025", "v4.1.2025", "4.1.2025",
		"version 4.1.2025 released", "version 19_7_1984",
		"version_19_7_1984", "version 1984_7_19",
		"version_1984_7_19", "version 1984.7.19",
		"version 1984-07_19", "version_1984-07_19",
		"build 1984_7_19", "release 19_7_1984",
		"version 7_19_1984", "version_7_19_84",
		"ernie-4.5-21b", "baidu/ernie-4.5-21b-a3b",
		"release 01.02.03.04 notes", "1_7_19_84", "1_2_03",
		"84.7.19", "1984_7_19T12:00:00",
		"order 1984 07 19", "1984 07 19 items",
	} {
		if hasRule(eng.Scan(s), "dob") {
			t.Errorf("version shape/label %q dob FP: %v", s, eng.Scan(s))
		}
	}
	if !hasRule(eng.Scan("dob: 4_1_2025"), "dob") {
		t.Errorf("labelled both-single DOB missed")
	}
}
