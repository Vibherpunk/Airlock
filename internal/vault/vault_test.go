package vault

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVaultDeterministicAndConcurrent(t *testing.T) {
	st := NewStore(1 * time.Hour)
	s := st.Get("sess-1")

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok1 := s.GetOrCreate("entity", "Acme Holdings LLC")
			tok2 := s.GetOrCreate("entity", "Acme Holdings LLC")
			if tok1 != tok2 {
				t.Errorf("non-deterministic token: %s vs %s", tok1, tok2)
			}
			if got := s.Rehydrate("Bill " + tok1); got != "Bill Acme Holdings LLC" {
				t.Errorf("rehydrate failed: %q", got)
			}
		}()
	}
	wg.Wait()
}

func TestVaultTTLEviction(t *testing.T) {
	st := NewStore(20 * time.Millisecond)
	s := st.Get("ephemeral")
	s.GetOrCreate("entity", "Acme LLC")
	if st.ActiveSessions() != 1 {
		t.Fatalf("expected 1 active session")
	}
	time.Sleep(35 * time.Millisecond)
	if st.ActiveSessions() != 0 {
		t.Fatalf("expected session evicted after TTL")
	}
}

func TestTypedCategoryTagsAndFormatPreservingTokens(t *testing.T) {
	st := NewStore(1 * time.Hour)
	defer st.Close()
	st.SetFormatPreserving(true)
	s := st.Get("fp-1")

	if got := s.GetOrCreate("person", "Sarah Jenkins"); got != "AIRLOCK_PERSON_01" {
		t.Fatalf("expected AIRLOCK_PERSON_01, got %s", got)
	}
	if got := s.GetOrCreate("org", "Northwind Corp"); got != "AIRLOCK_ORG_01" {
		t.Fatalf("expected AIRLOCK_ORG_01, got %s", got)
	}
	if got := s.GetOrCreate("product", "LedgerPro"); got != "AIRLOCK_PROD_01" {
		t.Fatalf("expected AIRLOCK_PROD_01, got %s", got)
	}
	if got := s.GetOrCreate("project", "Project Apollo"); got != "AIRLOCK_PROJ_01" {
		t.Fatalf("expected AIRLOCK_PROJ_01, got %s", got)
	}

	emailTok := s.GetOrCreate("pii_contact", "jane@acme.io")
	if !strings.HasSuffix(emailTok, "@example.com") {
		t.Fatalf("expected format-preserving email token, got %s", emailTok)
	}
	phoneTok := s.GetOrCreate("pii_contact", "+1-555-234-5678")
	if !strings.HasPrefix(phoneTok, "+1-555-010-") {
		t.Fatalf("expected format-preserving phone token, got %s", phoneTok)
	}
	cardTok := s.GetOrCreate("finance_card", "4532-0151-1283-0366")
	if !strings.HasPrefix(cardTok, "4000-0000-0000-") {
		t.Fatalf("expected format-preserving card token, got %s", cardTok)
	}
	ssnTok := s.GetOrCreate("identity", "412-34-5678")
	if !strings.HasPrefix(ssnTok, "900-00-") {
		t.Fatalf("expected format-preserving SSN token, got %s", ssnTok)
	}

	roundTrip := s.Rehydrate("Email " + emailTok + " phone " + phoneTok + " card " + cardTok + " ssn " + ssnTok)
	if roundTrip != "Email jane@acme.io phone +1-555-234-5678 card 4532-0151-1283-0366 ssn 412-34-5678" {
		t.Fatalf("round-trip rehydrate mismatch: %q", roundTrip)
	}
}

func TestFuzzyRehydration(t *testing.T) {
	st := NewStore(1 * time.Hour)
	defer st.Close()
	s := st.Get("fuzzy")
	s.GetOrCreate("entity", `Acme "Alpha" LLC`)

	out := s.Rehydrate("Lower: airlock_ent_01, Dash: AIRLOCK-ENT-01, Space: airlock ent 01")
	want := `Lower: Acme "Alpha" LLC, Dash: Acme "Alpha" LLC, Space: Acme "Alpha" LLC`
	if out != want {
		t.Fatalf("fuzzy rehydrate got %q, want %q", out, want)
	}

	frag := s.RehydrateJSONFragment(`{"org":"airlock_ent_01"}`)
	if frag != `{"org":"Acme \"Alpha\" LLC"}` {
		t.Fatalf("fuzzy JSON fragment got %q", frag)
	}
}

func TestEncryptedPersistenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	vPath := filepath.Join(dir, "vault.enc")
	kPath := filepath.Join(dir, "vault.key")

	st1 := NewStore(1 * time.Hour)
	if err := st1.EnablePersistence(vPath, kPath); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	s1 := st1.Get("persist-1")
	tok := s1.GetOrCreate("org", "Secretive Holdings LLC")
	st1.Close()

	// Ensure on-disk vault is encrypted (no plaintext leakage).
	diskBytes, err := os.ReadFile(vPath)
	if err != nil {
		t.Fatalf("read vault.enc: %v", err)
	}
	if strings.Contains(string(diskBytes), "Secretive Holdings LLC") {
		t.Fatalf("CRITICAL: plaintext leaked into vault.enc!")
	}

	// Reload into a brand-new Store and verify rehydration survives restart.
	st2 := NewStore(1 * time.Hour)
	defer st2.Close()
	if err := st2.EnablePersistence(vPath, kPath); err != nil {
		t.Fatalf("reload EnablePersistence: %v", err)
	}
	s2 := st2.Lookup("persist-1")
	if s2 == nil {
		t.Fatalf("expected persisted session restored after restart")
	}
	if got := s2.Rehydrate("Report for " + tok); got != "Report for Secretive Holdings LLC" {
		t.Fatalf("rehydrate after restart failed: %q", got)
	}
	if got := st2.ResolveAll("", "Report for "+tok); got != "Report for Secretive Holdings LLC" {
		t.Fatalf("ResolveAll across sessions failed: %q", got)
	}
	if !st2.PurgeSession("persist-1") {
		t.Fatalf("expected PurgeSession to return true")
	}
	if st2.ActiveSessions() != 0 {
		t.Fatalf("expected 0 active sessions after purge")
	}
}
