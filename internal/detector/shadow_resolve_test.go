package detector

import (
	"encoding/base64"
	"testing"

	"github.com/Vibherpunk/airlock/internal/config"
)

func shadowFindings(eng *Engine, text string) []Finding {
	var out []Finding
	for _, f := range eng.Scan(text) {
		if f.FromShadow {
			out = append(out, f)
		}
	}
	return out
}

func TestShadowExcessArchitectCases(t *testing.T) {
	eng := NewEngine(nil, nil)
	// Combined triggers, visible only: no shadow.
	if got := shadowFindings(eng, "Jane Public was here — and %20 more text"); len(got) != 0 {
		t.Fatalf("combined triggers visible only: %+v", got)
	}
	// Two hidden extras.
	got := shadowFindings(eng, "Jane Public met Jane%20Public and Jane%20Public — x")
	person := 0
	for _, f := range got {
		if f.Category == "person" {
			person++
		}
	}
	if person != 2 {
		t.Fatalf("two hidden extras person=%d got %+v", person, got)
	}
	// Visible twice + hidden once: one shadow occurrence.
	got = shadowFindings(eng, "Jane Public met Jane Public and Jane%20Public — x")
	if len(got) == 0 {
		t.Fatal("visible twice + hidden once: no shadow")
	}
	// Hidden only.
	if got := shadowFindings(eng, "Jane%20Public — x"); len(got) == 0 {
		t.Fatal("hidden only: no shadow")
	}
	// Nested encoding.
	if got := shadowFindings(eng, "Jane Public met Jane%2520Public — x"); len(got) == 0 {
		t.Fatal("nested encoding: no shadow")
	}
	if got := shadowFindings(eng, "Jane Public was here — %2520 x"); len(got) != 0 {
		t.Fatalf("bare nested trigger: %+v", got)
	}
	// Case variant hidden.
	if got := shadowFindings(eng, "Jane Public met jane%20public — x"); len(got) == 0 {
		t.Fatal("case variant hidden: no shadow")
	}
	// Base64 unchanged.
	b64 := base64.StdEncoding.EncodeToString([]byte("Jane Public"))
	if got := shadowFindings(eng, "Jane Public "+b64); len(got) == 0 {
		t.Fatal("base64 hidden: no shadow")
	}
}

func TestShadowExcessEntityPerson(t *testing.T) {
	eng := NewEngine([]config.CustomEntity{{Value: "Jane Public", Category: "entity", Action: "redact"}}, nil)
	got := shadowFindings(eng, "Jane Public met Jane%20Public — x")
	cats := map[string]bool{}
	for _, f := range got {
		cats[f.Category] = true
	}
	if !cats["entity"] || !cats["person"] {
		t.Fatalf("entity+person hidden: cats=%v got %+v", cats, got)
	}
	if got := shadowFindings(eng, "Jane Public was here — x"); len(got) != 0 {
		t.Fatalf("entity+person visible only: %+v", got)
	}
}

func TestResolveShadowExcessHelper(t *testing.T) {
	mk := func(cat string, start int) Finding {
		return Finding{RuleID: "r_" + cat, Category: cat, Value: "Jane Public", FromShadow: true, shadowStart: start, shadowEnd: start + 11}
	}
	direct := []Finding{{RuleID: "r", Category: CatIdentity, Value: "Jane Public", Start: 0, End: 11}}
	// Shift-mask: keep identity occurrence.
	got := resolveShadowExcess(direct, [][]Finding{{mk("person", 0), mk(CatIdentity, 20)}})
	if len(got) != 1 || got[0].Category != CatIdentity {
		t.Fatalf("shift-mask: %+v", got)
	}
	// Multi-pass non-accumulation.
	direct = []Finding{{RuleID: "r", Category: "person", Value: "Jane Public", Start: 0, End: 11}}
	got = resolveShadowExcess(direct, [][]Finding{{mk("person", 0)}, {mk("person", 0)}})
	if len(got) != 0 {
		t.Fatalf("multi-pass accumulation: %+v", got)
	}
	// Priority over order: keep secret.
	got = resolveShadowExcess(direct, [][]Finding{{mk("person", 0), mk(CatSecret, 20)}})
	if len(got) != 1 || got[0].Category != CatSecret {
		t.Fatalf("priority: %+v", got)
	}
}
