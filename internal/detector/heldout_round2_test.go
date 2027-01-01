package detector

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Synthetic-only held-out round-2 coverage. Every value is invented.

func scanHasRule(eng *Engine, text, ruleSub string) bool {
	for _, f := range eng.Scan(text) {
		if strings.Contains(f.RuleID, ruleSub) {
			return true
		}
	}
	return false
}

func scanHasCategory(eng *Engine, text, cat string) bool {
	for _, f := range eng.Scan(text) {
		if f.Category == cat {
			return true
		}
	}
	return false
}

const (
	jwtShortSig  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.abc123"
	jwtAlgNone   = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJzeW50aGV0aWMifQ."
	jwtEmptyPay  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.signaturepart123"
	jwtEmptyNone = "eyJhbGciOiJub25lIn0.e30."
)

func TestHeldoutShortUnsignedJWT(t *testing.T) {
	eng := NewEngine(nil, nil)
	for _, tok := range []string{jwtShortSig, jwtAlgNone, jwtEmptyPay, jwtEmptyNone} {
		if !IsJWT(tok) {
			t.Errorf("IsJWT(%q) = false", tok)
		}
		if !scanHasRule(eng, "token "+tok+" end", "secret_jwt") {
			t.Errorf("short/unsigned JWT not detected: %q findings=%v", tok, eng.Scan("token "+tok+" end"))
		}
	}
	// FP: dotted versions and eyJ lookalikes without an alg header.
	for _, s := range []string{
		"version 1.2.3 released",
		"eyJmb28iOiJiYXIifQ.eyJmb28iOiJiYXIifQ.abc123 end", // {"foo":"bar"} header, no alg
		"a.b.c dotted words here",
	} {
		if scanHasRule(eng, s, "secret_jwt") {
			t.Errorf("JWT FP on %q", s)
		}
	}
}

func TestHeldoutEmailUnknownTLDAndMixed(t *testing.T) {
	eng := NewEngine(nil, nil)
	leaks := []string{
		"reach jane [at] acme [dot] eu",
		"reach jane [at] acme [dot] in",
		"reach jane [at] acme [dot] name",
		"reach jane [at] acme [dot] museum",
		"reach jane.public at acme dot eu",
		"reach jane at acme dot museum",
		"reach mockingbird [at] acme [dot] io",
		"reach jane.test [at] acme [dot] io",
		"reach jane [at] mockingbird [dot] io",
		"reach jane [at] acme dot io",
		"reach jane at acme [dot] io",
		"reach jane.public [at] acme dot eu",
	}
	for _, s := range leaks {
		if !scanHasCategory(eng, s, CatPIIContact) {
			t.Errorf("email leak not detected: %q findings=%v", s, eng.Scan(s))
		}
	}
	fps := []string{
		"meet at noon dot museum",
		"look at the dot com bubble",
		"reach jane [at] example [dot] com",
		"reach jane [at] acme [dot] test",
		"the mockingbird sang at dawn",
	}
	for _, s := range fps {
		if scanHasRule(eng, s, "email_") {
			t.Errorf("email FP on %q: %v", s, eng.Scan(s))
		}
	}
}

func TestHeldoutHexNameVariantsAndDoubleB64(t *testing.T) {
	eng := NewEngine(nil, nil)
	hexOf := func(s string) string { return hex.EncodeToString([]byte(s)) }
	leaks := []string{
		"contact " + hexOf("jane public") + " end",
		"contact " + strings.ToUpper(hexOf("Jane Public")) + " end",
		"contact " + hexOf("JANE PUBLIC") + " end",
		"contact " + hexOf("Sean O'Brien") + " end",
		"contact 0x" + hexOf("Jane Public") + " end",
		"contact 0x" + hexOf("jane public") + " end",
	}
	for _, s := range leaks {
		if !scanHasRule(eng, s, "hex_encoded_pii") {
			t.Errorf("hex name not detected: %q findings=%v", s, eng.Scan(s))
		}
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, s := range []string{
		"contact " + b64(b64("jane.public@acme.io")) + " end",
		"contact " + b64(b64("Jane Public")) + " end",
	} {
		found := false
		for _, f := range eng.Scan(s) {
			if strings.HasPrefix(f.RuleID, "b64:b64:") {
				found = true
			}
		}
		if !found {
			t.Errorf("double-encoded value not detected: %q findings=%v", s, eng.Scan(s))
		}
	}
	// FP: hex-encoded prose.
	for _, s := range []string{
		"say " + hexOf("hello world") + " end",
		"say 0x" + hexOf("hello world") + " end",
	} {
		if scanHasRule(eng, s, "hex_encoded_pii") {
			t.Errorf("hex FP on %q", s)
		}
	}
}

func TestHeldoutMACUUIDIPv4Variants(t *testing.T) {
	eng := NewEngine(nil, nil)
	leaks := []struct{ text, rule string }{
		{"mac aabbccddeeff end", "mac_nosep"},
		{"device 001a2b3c4d5e end", "mac_nosep"},
		{"mac aa bb cc dd ee ff end", "mac_space"},
		{"mac AA BB CC DD EE FF end", "mac_space"},
		{"id 550e8400e29b61d4a716446655440000 end", "uuid_unhyphenated"}, // v6
		{"id 01890f3a7b2c7d4e8f90123456789abc end", "uuid_unhyphenated"}, // v7
		{"ip 00192.168.001.001 end", "ipv4_bare_scan"},
		{"ip 0x7f000001 end", "ipv4_single_int_hex"},
		{"address 2130706433 end", "ipv4_single_int_dec"},
		{"host 3232235521 end", "ipv4_single_int_dec"},
		{"ip 127.1 end", "ipv4_short"},
		{"host 192.168.1 end", "ipv4_short"},
		{"connect http://127.1/admin now", "ipv4_short"},
	}
	for _, tc := range leaks {
		if !scanHasRule(eng, tc.text, tc.rule) {
			t.Errorf("%q: rule %s not fired, findings=%v", tc.text, tc.rule, eng.Scan(tc.text))
		}
	}
	// FP: context-gated forms stay clean without IP context.
	fps := []struct{ text, rule string }{
		{"constant 0x7f000001 in code", "ipv4_single_int_hex"},
		{"order 2130706433 shipped", "ipv4_single_int_dec"},
		{"version 127.1 released", "ipv4_short"},
		{"price 192.168 total", "ipv4_short"},
		{"pattern abababababab repeated", "mac_nosep"},
		{"broadcast ff ff ff ff ff ff frame", "mac_space"},
	}
	for _, tc := range fps {
		if scanHasRule(eng, tc.text, tc.rule) {
			t.Errorf("FP %s on %q", tc.rule, tc.text)
		}
	}
}

func TestHeldoutPhoneDigitSpacedVariants(t *testing.T) {
	eng := NewEngine(nil, nil)
	leaks := []string{
		"call 2-0-6-2-3-4-5-6-7-8 now",
		"call 2\t0\t6\t2\t3\t4\t5\t6\t7\t8 now",
		"call 2\n0\n6\n2\n3\n4\n5\n6\n7\n8 now",
		"call 2 0 6 - 2 3 4 - 5 6 7 8 now",
		"call 206 - 234 - 5678 now",
		"call 206\t234\t5678 now",
		"call 206\n234\n5678 now",
		"call 1 2 0 6 2 3 4 5 6 7 8 now",
	}
	for _, s := range leaks {
		if !scanHasCategory(eng, s, CatPIIContact) {
			t.Errorf("phone variant not detected: %q findings=%v", s, eng.Scan(s))
		}
	}
	for _, s := range []string{
		"count 1 - 2 - 3 - 4 - 5 - 6 - 7 - 8 - 9 - 0 done",
		"section 2 - 3 - 4 overview",
	} {
		if scanHasRule(eng, s, "phone_") {
			t.Errorf("phone FP on %q: %v", s, eng.Scan(s))
		}
	}
}

func TestHeldoutReidentificationVariants(t *testing.T) {
	eng := NewEngine(nil, nil)
	leaks := []string{
		"one of the 12 nurses at Harwell",
		"one among 12 nurses at Harwell",
		"one among the 12 nurses at Harwell",
		"1/12 nurses at Harwell",
		"she is 1 / 12 nurses on the ward",
	}
	for _, s := range leaks {
		if !scanHasRule(eng, s, "reidentification") {
			t.Errorf("reid leak not detected: %q findings=%v", s, eng.Scan(s))
		}
	}
	fps := []string{
		"exactly 1 server leader in the cluster",
		"one of 12 chapters in the book",
		"one of the 12 chapters in the book",
		"1/12 chapters complete",
		"exactly one server in the rack",
	}
	for _, s := range fps {
		if scanHasRule(eng, s, "reidentification") {
			t.Errorf("reid FP on %q: %v", s, eng.Scan(s))
		}
	}
}
