package schema

import (
	"encoding/json"
	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/vault"
	"strings"
	"testing"
	"time"
)

func TestSyntheticCanaryClasses(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.signaturepart123456"
	cases := []struct{ name, content, canary string }{
		{"name", "Jane Public", "Jane Public"},
		{"name_lower", "jane public", "jane public"},
		{"name_reversed", "Public, Jane", "Public, Jane"},
		{"ssn", "412-34-5678", "412-34-5678"},
		{"ssn_dotted", "412.34.5678", "412.34.5678"},
		{"email", "jane.public@acme.io", "jane.public@acme.io"},
		{"phone", "206-234-5678", "206-234-5678"},
		{"dob", "1984-07-19", "1984-07-19"},
		{"address", "742 Evergreen Terrace", "742 Evergreen Terrace"},
		{"pobox", "PO Box 1234", "PO Box 1234"},
		{"secret_key", "sk_" + "live_99a8b7c6d5e4f3a2b1c0d9e8f7", "sk_live_"},
		{"jwt_text", jwt, jwt},
		{"lowercase_nonlexicon", "zebedee quuxworth", "zebedee quuxworth"},
		{"unicode_name", "José García", "José García"},
		{"spaced_digits_ssn", "4 1 2 3 4 5 6 7 8", "4 1 2 3 4 5 6 7 8"},
	}
	for _, tc := range cases {
		eng := detector.NewEngine(nil, nil)
		st := vault.NewStore(time.Hour)
		sess := st.Get(tc.name)
		payload, _ := json.Marshal(map[string]any{"model": "muse-spark-1.3-contributor", "messages": []any{map[string]any{"role": "user", "content": tc.content}}})
		out, res, err := InspectAndSanitize(payload, eng, cloudGatedOptions(sess))
		leaked := strings.Contains(string(out), tc.canary)
		t.Logf("CANARY %s blocked=%v redactions=%d leaked=%v err=%v", tc.name, len(res.BlockFindings) > 0, res.RedactedCount, leaked, err)
		if leaked {
			t.Errorf("CANARY LEAK %s", tc.name)
		}
		st.Close()
	}
	for _, field := range []string{"signature", "encrypted_content"} {
		eng := detector.NewEngine(nil, nil)
		st := vault.NewStore(time.Hour)
		sess := st.Get(field)
		payload, _ := json.Marshal(map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "thinking", "thinking": "plan", field: jwt}}}}})
		out, res, _ := InspectAndSanitize(payload, eng, cloudGatedOptions(sess))
		t.Logf("CANARY opaque_%s blocked=%v forwarded_raw=%v", field, len(res.BlockFindings) > 0, strings.Contains(string(out), jwt))
		if strings.Contains(string(out), jwt) {
			t.Errorf("CANARY LEAK opaque_%s", field)
		}
		st.Close()
	}
	eng := detector.NewEngine(nil, nil)
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("mm")
	payload := []byte(`{"model":"x","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`)
	_, res, _ := InspectAndSanitize(payload, eng, cloudGatedOptions(sess))
	t.Logf("CANARY multimodal detected=%v kinds=%v blocked=%v", res.HasMultimodal, res.MultimodalKinds, len(res.BlockFindings) > 0)
}
