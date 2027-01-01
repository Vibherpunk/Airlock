package schema

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/config"
	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/vault"
)

// Synthetic-only coverage for multimodal stripping on cloud_gated
// routes: attachment parts become a text placeholder, images never
// forward, secrets inside a stripped part still hard-block, and
// surrounding text masking is unchanged.

func stripOpts(sess *vault.Session) Options {
	redact := map[string]bool{}
	for _, c := range config.DefaultCloudRedactCategories() {
		redact[c] = true
	}
	return Options{
		BlockSet:        map[string]bool{detector.CatSecret: true},
		RedactSet:       redact,
		StripMultimodal: true,
		Session:         sess,
	}
}

func walkStrip(t *testing.T, payload string) (string, *WalkResult) {
	t.Helper()
	st := vault.NewStore(time.Hour)
	t.Cleanup(st.Close)
	out, res, err := InspectAndSanitize([]byte(payload), detector.NewEngine(nil, nil), stripOpts(st.Get("strip-test")))
	if err != nil {
		t.Fatalf("InspectAndSanitize: %v", err)
	}
	return string(out), res
}

func TestStripMultimodalPartShapes(t *testing.T) {
	pngB64 := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nsynthetic-image-bytes"))
	cases := []struct {
		name    string
		payload string
		want    string // substring that must survive
	}{
		{
			"openai_image_url_data",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"look at this"},{"type":"image_url","image_url":{"url":"data:image/png;base64,` + pngB64 + `"}}]}]}`,
			"look at this",
		},
		{
			"openai_image_url_remote",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/photo.png"}}]}]}`,
			"[image removed by Airlock]",
		},
		{
			"responses_input_image",
			`{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_image","image_url":"data:image/jpeg;base64,` + pngB64 + `"}]}]}`,
			`"type":"input_text"`,
		},
		{
			"anthropic_image_source",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + pngB64 + `"}},{"type":"text","text":"describe"}]}]}`,
			"describe",
		},
		{
			"anthropic_document_pdf",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"` + pngB64 + `"}}]}]}`,
			"[image removed by Airlock]",
		},
		{
			"gemini_inline_data",
			`{"contents":[{"parts":[{"text":"hi"},{"inlineData":{"mimeType":"image/png","data":"` + pngB64 + `"}}]}]}`,
			"hi",
		},
		{
			"gemini_file_data",
			`{"contents":[{"parts":[{"fileData":{"mimeType":"image/png","fileUri":"https://example.com/f.png"}}]}]}`,
			"[image removed by Airlock]",
		},
		{
			"embedded_data_uri_in_prose",
			`{"model":"m","messages":[{"role":"user","content":"see data:image/png;base64,` + pngB64 + ` end"}]}`,
			"see [image removed by Airlock] end",
		},
		{
			"svg_data_uri",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/svg+xml,<svg><text>Jane Public</text></svg>"}}]}]}`,
			"[image removed by Airlock]",
		},
		{
			"untyped_image_url_key",
			`{"model":"m","messages":[{"role":"user","content":"x"}],"attachment":{"image_url":"data:image/png;base64,` + pngB64 + `"}}`,
			"[image removed by Airlock]",
		},
		{
			"input_audio",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"` + pngB64 + `","format":"wav"}}]}]}`,
			"[image removed by Airlock]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, res := walkStrip(t, tc.payload)
			if len(res.BlockFindings) != 0 {
				t.Fatalf("blocked: %v", res.BlockFindings)
			}
			if res.StrippedMultimodal < 1 {
				t.Errorf("StrippedMultimodal=%d, want >=1 (out=%s)", res.StrippedMultimodal, out)
			}
			if res.UnstrippedMultimodal != 0 {
				t.Errorf("UnstrippedMultimodal=%d, want 0", res.UnstrippedMultimodal)
			}
			if !strings.Contains(out, "[image removed by Airlock]") {
				t.Errorf("placeholder missing: %s", out)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("want substring %q in %s", tc.want, out)
			}
			for _, leak := range []string{"data:image", "data:application/pdf", pngB64, "example.com/photo.png", "example.com/f.png", "Jane Public"} {
				if strings.Contains(out, leak) {
					t.Errorf("leaked %q in %s", leak, out)
				}
			}
		})
	}
}

func TestStripMultimodalKeepsTextMasking(t *testing.T) {
	out, res := walkStrip(t, `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"email jane.public@acme.io about it"},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`)
	if len(res.BlockFindings) != 0 {
		t.Fatalf("blocked: %v", res.BlockFindings)
	}
	if strings.Contains(out, "jane.public@acme.io") {
		t.Errorf("PII forwarded raw: %s", out)
	}
	if res.RedactedCount < 1 {
		t.Errorf("expected text redaction, got %d", res.RedactedCount)
	}
}

func TestStripMultimodalSecretInsidePartBlocks(t *testing.T) {
	secret := "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7"
	pngWithSecret := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nkey=" + secret))
	cases := []struct{ name, payload string }{
		{
			"secret_in_png_bytes",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + pngWithSecret + `"}}]}]}`,
		},
		{
			"secret_in_svg",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/svg+xml,<svg><text>` + secret + `</text></svg>"}}]}]}`,
		},
		{
			"secret_in_anthropic_source_data",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + pngWithSecret + `"}}]}]}`,
		},
		{
			"secret_in_sibling_text",
			`{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"` + secret + `"},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, res := walkStrip(t, tc.payload)
			if len(res.BlockFindings) == 0 {
				t.Errorf("secret did not hard-block")
			}
		})
	}
}

func TestStripMultimodalPIIInsideImageDoesNotBlock(t *testing.T) {
	// A screenshot whose bytes contain a name/email is removed, not
	// forwarded, so it must not 403 the session.
	pngWithPII := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nJane Public jane.public@acme.io"))
	out, res := walkStrip(t, `{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,`+pngWithPII+`"}}]}]}`)
	if len(res.BlockFindings) != 0 {
		t.Fatalf("PII inside stripped image blocked: %v", res.BlockFindings)
	}
	if strings.Contains(out, "Jane") || strings.Contains(out, pngWithPII) {
		t.Errorf("image content forwarded: %s", out)
	}
}

func TestStripMultimodalTextDataURINotStripped(t *testing.T) {
	out, res := walkStrip(t, `{"model":"m","messages":[{"role":"user","content":"data:text/plain,hello world"}]}`)
	if res.StrippedMultimodal != 0 {
		t.Errorf("text data URI stripped: %s", out)
	}
	if !strings.Contains(out, "hello world") {
		t.Errorf("text data URI content lost: %s", out)
	}
}

func TestStripMultimodalOffByDefault(t *testing.T) {
	st := vault.NewStore(time.Hour)
	t.Cleanup(st.Close)
	opts := stripOpts(st.Get("strip-off"))
	opts.StripMultimodal = false
	out, res, err := InspectAndSanitize(
		[]byte(`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`),
		detector.NewEngine(nil, nil), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasMultimodal || res.StrippedMultimodal != 0 {
		t.Errorf("strip-off: HasMultimodal=%v Stripped=%d", res.HasMultimodal, res.StrippedMultimodal)
	}
	if !strings.Contains(string(out), "data:image/png") {
		t.Errorf("strip-off mutated payload: %s", out)
	}
}

func TestStripMultimodalReadOnlyFieldUnstripped(t *testing.T) {
	// A data URI in the read-only model field cannot be stripped;
	// it must count as unstripped so the caller fails closed.
	_, res := walkStrip(t, `{"model":"data:image/png;base64,iVBORw0KGgo=","messages":[]}`)
	if res.UnstrippedMultimodal < 1 {
		t.Errorf("UnstrippedMultimodal=%d, want >=1 (blocks=%v)", res.UnstrippedMultimodal, res.BlockFindings)
	}
}

func TestStripMultimodalMultipleParts(t *testing.T) {
	out, res := walkStrip(t, `{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}},{"type":"image_url","image_url":{"url":"data:image/jpeg;base64,/9j/4AAQ"}},{"type":"text","text":"two pics"}]}]}`)
	if res.StrippedMultimodal != 2 {
		t.Errorf("StrippedMultimodal=%d, want 2 (out=%s)", res.StrippedMultimodal, out)
	}
	if strings.Count(out, "[image removed by Airlock]") != 2 {
		t.Errorf("placeholder count wrong: %s", out)
	}
}

func TestStripMultimodalAdversarialShapes(t *testing.T) {
	secret := "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7"
	cases := []struct {
		name        string
		payload     string
		wantBlock   bool
		wantStrip   bool
		wantUnstrip bool
		leak        string
	}{
		{
			name:      "tool_result_image",
			payload:   `{"model":"m","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}]}]}]}`,
			wantStrip: true, leak: "iVBORw0KGgo=",
		},
		{
			name:      "image_in_arguments_json",
			payload:   `{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{\"type\":\"image_url\",\"image_url\":{\"url\":\"data:image/png;base64,iVBORw0KGgo=\"}}"}}]}]}`,
			wantStrip: true, leak: "data:image",
		},
		{
			name:      "uppercase_type_and_data_uri",
			payload:   `{"model":"m","messages":[{"role":"user","content":[{"type":"IMAGE_URL","image_url":{"url":"DATA:IMAGE/PNG;BASE64,iVBORw0KGgo="}}]}]}`,
			wantStrip: true, leak: "iVBORw0KGgo=",
		},
		{
			name:      "anthropic_url_source",
			payload:   `{"model":"m","messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://example.com/x.png"}}]}]}`,
			wantStrip: true, leak: "example.com/x.png",
		},
		{
			name:      "secret_in_data_uri_header_param",
			payload:   `{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;name=` + secret + `;base64,iVBORw0KGgo="}}]}]}`,
			wantBlock: true,
		},
		{
			name:      "gemini_text_plus_inline_pii_masked",
			payload:   `{"contents":[{"parts":[{"text":"mail jane.public@acme.io","inlineData":{"mimeType":"image/png","data":"iVBORw0KGgo="}}]}]}`,
			wantStrip: true, leak: "jane.public@acme.io",
		},
		{
			name:        "binary_mime_label_long_content_unstripped",
			payload:     `{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}},{"mimeType":"image/png","content":"` + strings.Repeat("QUJD", 30) + `"}]}]}`,
			wantStrip:   true,
			wantUnstrip: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, res := walkStrip(t, tc.payload)
			if tc.wantBlock && len(res.BlockFindings) == 0 {
				t.Errorf("expected block, out=%s", out)
			}
			if !tc.wantBlock && len(res.BlockFindings) != 0 {
				t.Errorf("unexpected block %v out=%s", res.BlockFindings, out)
			}
			if tc.wantStrip && res.StrippedMultimodal < 1 {
				t.Errorf("expected strip, out=%s", out)
			}
			if tc.wantUnstrip && res.UnstrippedMultimodal < 1 {
				t.Errorf("expected unstripped>=1, out=%s", out)
			}
			if tc.leak != "" && strings.Contains(out, tc.leak) {
				t.Errorf("leaked %q in %s", tc.leak, out)
			}
		})
	}
}

func TestStripMultimodalEmptyMimeBase64DataURI(t *testing.T) {
	// Some clients emit screenshots as data:;base64,... (empty media
	// type). That is an attachment and must strip, whole-value and
	// embedded; plain empty-mime text must not.
	out, res := walkStrip(t, `{"model":"m","messages":[{"role":"user","content":"data:;base64,iVBORw0KGgo="}]}`)
	if res.StrippedMultimodal != 1 || strings.Contains(out, "iVBORw0KGgo=") {
		t.Errorf("empty-mime base64 not stripped: stripped=%d out=%s", res.StrippedMultimodal, out)
	}
	out, res = walkStrip(t, `{"model":"m","messages":[{"role":"user","content":"shot: data:;base64,iVBORw0KGgo= done"}]}`)
	if res.StrippedMultimodal != 1 || !strings.Contains(out, "shot: [image removed by Airlock] done") {
		t.Errorf("embedded empty-mime base64 not stripped: stripped=%d out=%s", res.StrippedMultimodal, out)
	}
	// Empty-media-type plain form also strips: it is
	// indistinguishable from an underspecified attachment and
	// previously hard-403ed cloud_gated requests.
	out, res = walkStrip(t, `{"model":"m","messages":[{"role":"user","content":"data:,hello world"}]}`)
	if res.StrippedMultimodal != 1 || strings.Contains(out, "hello world") {
		t.Errorf("plain empty-mime not stripped: stripped=%d out=%s", res.StrippedMultimodal, out)
	}
	// Bare-kind and unknown-type textual forms strip too.
	for _, uri := range []string{"data:text,hello", "data:json,{}", "data:foo/json,{}"} {
		out, res = walkStrip(t, `{"model":"m","messages":[{"role":"user","content":"`+uri+`"}]}`)
		if res.StrippedMultimodal != 1 {
			t.Errorf("%s not stripped: stripped=%d out=%s", uri, res.StrippedMultimodal, out)
		}
	}
}
