package detector

import "testing"

// Em dash elsewhere must not turn a visible name into shadow findings.
func TestShadowDuplicateEmDash(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, text := range []string{
		"Jane Public was here — and more text",
		"Jane Public was here %20 and more text",
	} {
		for _, f := range eng.Scan(text) {
			if f.FromShadow {
				t.Fatalf("%q: unexpected shadow finding %+v", text, f)
			}
		}
	}
}
