package table

import (
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Options configures explicit offline column-level sanitization for financial/accounting CSVs.
type Options struct {
	PseudonymizeCols []string // e.g. ["vendor", "account_name", "entity"]
	IndexScaleCols   []string // e.g. ["amount", "balance", "revenue"]
	NormalizeBase100 bool     // if true, normalizes each numeric column to % of max abs value (one-way)
	DropCols         []string // e.g. ["account_number", "ssn", "routing_number"]
	MapOutPath       string   // optional 0600 JSON map for reversible offline decode
}

// MapFile stores the local offline reverse mapping (written 0600, never sent to any LLM).
type MapFile struct {
	Scalar float64           `json:"scalar,omitempty"`
	Tokens map[string]string `json:"tokens"` // token -> original
}

// SanitizeCSV reads CSV from r, applies explicit column drops/pseudonymization/scaling, and writes to w.
func SanitizeCSV(r io.Reader, w io.Writer, opts Options) (*MapFile, error) {
	cr := csv.NewReader(r)
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("read csv: %w", err)
	}
	if len(rows) == 0 {
		return &MapFile{Tokens: map[string]string{}}, nil
	}

	header := rows[0]
	dropIdx := indexSet(header, opts.DropCols)
	pseudoIdx := indexSet(header, opts.PseudonymizeCols)
	scaleIdx := indexSet(header, opts.IndexScaleCols)

	// Assign strictly unique tags per pseudonymized column so two columns sharing an 8-char prefix
	// (e.g. customer_primary & customer_billing) never collide in MapFile.Tokens.
	colTags := make(map[int]string, len(pseudoIdx))
	usedTags := map[string]int{}
	for i := 0; i < len(header); i++ {
		if !pseudoIdx[i] || dropIdx[i] {
			continue
		}
		base := cleanColTag(header[i])
		usedTags[base]++
		if usedTags[base] > 1 {
			colTags[i] = fmt.Sprintf("%s%d", base, usedTags[base])
		} else {
			colTags[i] = base
		}
	}

	scalar, err := cryptoScalar()
	if err != nil {
		return nil, err
	}

	colMax := map[int]float64{}
	if opts.NormalizeBase100 {
		for col := range scaleIdx {
			maxAbs := 0.0
			for _, row := range rows[1:] {
				if col < len(row) {
					if v, ok := parseNumber(row[col]); ok && math.Abs(v) > maxAbs {
						maxAbs = math.Abs(v)
					}
				}
			}
			colMax[col] = maxAbs
		}
	}

	forward := map[string]string{}
	reverse := map[string]string{}
	colCounters := map[int]int{}

	outRows := make([][]string, 0, len(rows))
	var outHeader []string
	for i, h := range header {
		if dropIdx[i] {
			continue
		}
		outHeader = append(outHeader, h)
	}
	outRows = append(outRows, outHeader)

	for _, row := range rows[1:] {
		var outRow []string
		for i := 0; i < len(header); i++ {
			if dropIdx[i] {
				continue
			}
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			if pseudoIdx[i] && strings.TrimSpace(cell) != "" {
				key := fmt.Sprintf("%d:%s", i, cell)
				tok, ok := forward[key]
				if !ok {
					colCounters[i]++
					tok = fmt.Sprintf("COL_%s_%03d", colTags[i], colCounters[i])
					forward[key] = tok
					reverse[tok] = cell
				}
				cell = tok
			} else if scaleIdx[i] && strings.TrimSpace(cell) != "" {
				if v, ok := parseNumber(cell); ok {
					if opts.NormalizeBase100 {
						if m := colMax[i]; m > 0 {
							cell = fmt.Sprintf("%.4f", (v/m)*100.0)
						} else {
							cell = "0.0000"
						}
					} else {
						cell = fmt.Sprintf("%.6f", v*scalar)
					}
				}
			}
			outRow = append(outRow, cell)
		}
		outRows = append(outRows, outRow)
	}

	cw := csv.NewWriter(w)
	if err := cw.WriteAll(outRows); err != nil {
		return nil, fmt.Errorf("write csv: %w", err)
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return nil, err
	}

	mf := &MapFile{Tokens: reverse}
	if !opts.NormalizeBase100 && len(scaleIdx) > 0 {
		mf.Scalar = scalar
	}
	if opts.MapOutPath != "" {
		mapDir := filepath.Dir(opts.MapOutPath)
		if err := os.MkdirAll(mapDir, 0o700); err != nil {
			return nil, fmt.Errorf("create map dir: %w", err)
		}
		b, err := json.MarshalIndent(mf, "", "  ")
		if err != nil {
			return nil, err
		}
		tmp, err := os.CreateTemp(mapDir, ".airlock-map-*.tmp")
		if err != nil {
			return nil, fmt.Errorf("create temp map file: %w", err)
		}
		tmpName := tmp.Name()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return nil, fmt.Errorf("chmod temp map file: %w", err)
		}
		if _, err := tmp.Write(append(b, '\n')); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return nil, fmt.Errorf("write map file: %w", err)
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return nil, fmt.Errorf("close map file: %w", err)
		}
		if err := os.Rename(tmpName, opts.MapOutPath); err != nil {
			_ = os.Remove(tmpName)
			return nil, fmt.Errorf("rename map file: %w", err)
		}
	}
	return mf, nil
}

func indexSet(header []string, names []string) map[int]bool {
	want := map[string]bool{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" {
			want[n] = true
		}
	}
	out := map[int]bool{}
	for i, h := range header {
		if want[strings.ToLower(strings.TrimSpace(h))] {
			out[i] = true
		}
	}
	return out
}

func parseNumber(s string) (float64, bool) {
	c := strings.TrimSpace(s)
	neg := false
	if strings.HasPrefix(c, "(") && strings.HasSuffix(c, ")") {
		neg = true
		c = c[1 : len(c)-1]
	}
	c = strings.ReplaceAll(c, "$", "")
	c = strings.ReplaceAll(c, ",", "")
	c = strings.TrimSpace(c)
	v, err := strconv.ParseFloat(c, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	if neg {
		v = -v
	}
	return v, true
}

func cleanColTag(h string) string {
	var b strings.Builder
	for i := 0; i < len(h) && b.Len() < 8; i++ {
		c := h[i]
		if c >= 'a' && c <= 'z' {
			b.WriteByte(c - 32)
		} else if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "VAL"
	}
	return b.String()
}

func cryptoScalar() (float64, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(660000))
	if err != nil {
		return 0, err
	}
	return 0.23 + float64(n.Int64())/1000000.0, nil
}
