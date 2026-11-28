package table

import (
	"bytes"
	"strings"
	"testing"
)

func TestSanitizeCSVColumnLevelAndUniqueTags(t *testing.T) {
	in := "customer_primary,customer_billing,account_number,revenue,margin_pct\nAcme Corp,Beta LLC,004829104,$100000,42%\nGamma Inc,Delta Co,009918273,$50000,38%\n"
	var out bytes.Buffer
	mf, err := SanitizeCSV(strings.NewReader(in), &out, Options{
		PseudonymizeCols: []string{"customer_primary", "customer_billing"},
		DropCols:         []string{"account_number"},
		IndexScaleCols:   []string{"revenue"},
		NormalizeBase100: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, "004829104") || strings.Contains(got, "Acme Corp") || strings.Contains(got, "Beta LLC") || strings.Contains(got, "100000") {
		t.Fatalf("sensitive values leaked into sanitized CSV:\n%s", got)
	}
	if !strings.Contains(got, "COL_CUSTOMER_001") || !strings.Contains(got, "COL_CUSTOMER2_001") {
		t.Fatalf("expected distinct tags for colliding 8-char prefixes:\n%s", got)
	}
	if mf.Tokens["COL_CUSTOMER_001"] != "Acme Corp" || mf.Tokens["COL_CUSTOMER2_001"] != "Beta LLC" {
		t.Fatalf("reverse map collision detected: %+v", mf.Tokens)
	}
}
