package detector

import (
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"
)

// Regression: hex validator nested rescan inside parallel workers must
// not deadlock on scanSem. Concurrent large requests each carrying a
// large hex token decoding to printable text.
func TestConcurrentLargeHexNoDeadlock(t *testing.T) {
	eng := NewEngine(nil, nil)
	plain := strings.Repeat("hello world this is printable text. ", 2000) // ~74KB
	token := hex.EncodeToString([]byte(plain))
	text := strings.Repeat("padding words here ", 2000) + " " + token
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				// Distinct text per goroutine: identical text would
				// singleflight-coalesce into one leader and never
				// reproduce the semaphore deadlock.
				_ = eng.Scan(text + " variant" + string(rune('a'+i)))
			}(i)
		}
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("deadlock: concurrent large hex scans did not finish")
	}
}
