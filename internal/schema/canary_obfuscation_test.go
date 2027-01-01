package schema

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/vault"
)

// Synthetic-only obfuscation canaries. Every value is invented.
func TestSyntheticObfuscationCanaries(t *testing.T) {
	b64ssn := base64.StdEncoding.EncodeToString([]byte("ssn 412-34-5678"))
	hexssn := hex.EncodeToString([]byte("412-34-5678"))
	urlmail := url.QueryEscape("jane.public@acme.io")
	cases := []struct{ name, content, canary string }{
		{"misspelled_name_ctx", "patient: Jnae Publci, visit notes", "Publci"},
		{"unicode_name", "patient José García attended", "García"},
		{"unicode_homoglyph", "patient Jаne Public attended", "Public"}, // Cyrillic а
		{"initials_ctx", "patient J. Public, DOB on file", "J. Public"},
		{"nickname", "Janey Public called about billing", "Janey Public"},
		{"split_ssn", "ssn 412 34 5678", "5678"},
		{"split_ssn_newline", "ssn 412\n34\n5678", "5678"},
		{"spaced_ssn", "4 1 2 3 4 5 6 7 8", "4 1 2"},
		{"split_phone", "call 206 234 5678 today", "234 5678"},
		{"split_email", "jane . public @ acme . io", "acme"},
		{"ocr_spacing", "J a n e   P u b l i c", "P u b l i c"},
		{"ocr_digits", "SSN 4l2-34-5678", "5678"},
		{"base64_ssn", "blob " + b64ssn, b64ssn},
		{"hex_ssn", "blob " + hexssn, hexssn},
		{"url_email", "mail " + urlmail, urlmail},
		{"filename_name", "see Jane_Public_intake_2026.pdf", "Jane_Public"},
		{"filename_ssn", "file 412-34-5678.pdf", "412-34-5678"},
		{"partial_address", "lives at 742 Evergreen, ZIP 98075", "742 Evergreen"},
		{"zip_plus4", "ZIP 98075-1234", "98075-1234"},
		{"dob_slash", "born 07/19/1984", "07/19/1984"},
		{"dob_words", "born July 19, 1984", "July 19, 1984"},
		{"dob_short", "DOB 7/19/84", "7/19/84"},
		{"account_number", "account number 123456789012", "123456789012"},
		{"routing_number", "routing 021000021", "021000021"},
		{"plate", "plate ABC1234", "ABC1234"},
		{"vin", "VIN 1HGCM82633A004352", "1HGCM82633A004352"},
		{"ipv4", "device ip 192.168.44.17", "192.168.44.17"},
		{"device_id", "device id a1b2c3d4-e5f6-7890-abcd-ef1234567890", "a1b2c3d4-e5f6"},
		{"lowercase_nonlexicon_ctx", "patient zebedee quuxworth", "quuxworth"},
		{"reidentification", "the only left-handed oboist at Harwell Beaverton, age 41, ZIP 98075", "left-handed oboist"},
	}
	for _, tc := range cases {
		eng := detector.NewEngine(nil, nil)
		st := vault.NewStore(time.Hour)
		sess := st.Get(tc.name)
		payload, _ := json.Marshal(map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": tc.content}}})
		out, res, err := InspectAndSanitize(payload, eng, cloudGatedOptions(sess))
		blocked := len(res.BlockFindings) > 0 || err != nil
		leaked := strings.Contains(string(out), tc.canary) && !blocked
		t.Logf("OBFUSC %s blocked=%v redactions=%d leaked=%v", tc.name, blocked, res.RedactedCount, leaked)
		if leaked {
			t.Errorf("%s: canary %q forwarded raw in %s", tc.name, tc.canary, out)
		}
		st.Close()
	}

	// Nested JSON / tool args.
	eng := detector.NewEngine(nil, nil)
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("nested")
	payload := []byte(`{"model":"x","messages":[{"role":"assistant","tool_calls":[{"function":{"name":"lookup","arguments":"{\"patient\":\"Jane Public\",\"ssn\":\"412-34-5678\"}"}}]}]}`)
	out, res, err := InspectAndSanitize(payload, eng, cloudGatedOptions(sess))
	if err == nil && len(res.BlockFindings) == 0 && strings.Contains(string(out), "412-34-5678") {
		t.Errorf("nested tool args leaked SSN: %s", out)
	}
	t.Logf("OBFUSC nested_tool blocked=%v redactions=%d", len(res.BlockFindings) > 0, res.RedactedCount)

	// Rehydration exactness: placeholder must map back to original in vault.
	eng2 := detector.NewEngine(nil, nil)
	st2 := vault.NewStore(time.Hour)
	defer st2.Close()
	sess2 := st2.Get("rehydrate")
	p2, _ := json.Marshal(map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": "Jane Public jane.public@acme.io"}}})
	out2, _, _ := InspectAndSanitize(p2, eng2, cloudGatedOptions(sess2))
	if strings.Contains(string(out2), "jane.public@acme.io") {
		t.Errorf("rehydration setup leaked email: %s", out2)
	}
	restored := sess2.Rehydrate(string(out2))
	if !strings.Contains(restored, "jane.public@acme.io") {
		t.Errorf("rehydration not exact: %s", restored)
	}

	// False positives: ordinary code must survive unblocked and unmangled.
	code := "func parseZIP(s string) int { return len(s) } // build 2026-12-31, version 1.2.3, port 8440"
	eng3 := detector.NewEngine(nil, nil)
	st3 := vault.NewStore(time.Hour)
	defer st3.Close()
	p3, _ := json.Marshal(map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": code}}})
	out3, res3, err3 := InspectAndSanitize(p3, eng3, cloudGatedOptions(st3.Get("code")))
	if err3 != nil || len(res3.BlockFindings) > 0 || !strings.Contains(string(out3), "parseZIP") {
		t.Errorf("code false positive: blocked=%v err=%v out=%s", len(res3.BlockFindings) > 0, err3, out3)
	}
	t.Logf("OBFUSC code_fp redactions=%d", res3.RedactedCount)
}
