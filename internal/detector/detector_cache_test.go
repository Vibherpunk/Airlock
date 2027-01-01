package detector

import (
	"reflect"
	"strings"
	"sync"
	"testing"
)

func largeSyntheticText() string {
	chunk := "Review update — contact Jane Public at jane.public@example.com, token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.signaturepart1234567890, progress 100%25. "
	return strings.Repeat(chunk, 400)
}

func TestScanCacheMatchesUncachedAndIsolatesMutation(t *testing.T) {
	e := NewEngine(nil, nil)
	text := largeSyntheticText()
	want := e.scanUncached(text)
	got := e.Scan(text)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cached-path findings differ from uncached: got %d want %d", len(got), len(want))
	}
	if len(got) > 0 {
		got[0].RuleID = "mutated"
	}
	again := e.Scan(text)
	if !reflect.DeepEqual(again, want) {
		t.Fatalf("cache was mutated through returned slice")
	}
}

func TestScanConcurrentLargeText(t *testing.T) {
	e := NewEngine(nil, nil)
	text := largeSyntheticText()
	want := e.scanUncached(text)
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := e.Scan(text); !reflect.DeepEqual(got, want) {
				errs <- "findings differ"
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}
