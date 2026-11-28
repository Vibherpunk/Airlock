package vault

import (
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
