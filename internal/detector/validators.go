package detector

import (
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode"
)

// DigitsOnly extracts ASCII digits from s.
func DigitsOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// ValidLuhn checks the Luhn checksum over a digit string.
func ValidLuhn(digits string) bool {
	if len(digits) < 12 || len(digits) > 19 {
		return false
	}
	allSame := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		n := int(c - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// ValidPaymentCard checks card IIN prefix + length + Luhn checksum.
func ValidPaymentCard(raw string) bool {
	d := DigitsOnly(raw)
	n := len(d)
	if n < 13 || n > 19 {
		return false
	}
	// Exempt Airlock's reserved synthetic card range (4000-0000-00XX-XXXX) so
	// placeholders are never double-redacted on subsequent turns or vault staging.
	if n == 16 && strings.HasPrefix(d, "4000000000") {
		return false
	}
	validPrefix := false
	switch {
	case strings.HasPrefix(d, "4") && (n == 13 || n == 16 || n == 19):
		validPrefix = true
	case (strings.HasPrefix(d, "34") || strings.HasPrefix(d, "37")) && n == 15:
		validPrefix = true
	case n == 16 && len(d) >= 2 && d[:2] >= "51" && d[:2] <= "55":
		validPrefix = true
	case n == 16 && len(d) >= 4 && d[:4] >= "2221" && d[:4] <= "2720":
		validPrefix = true
	case n == 16 && (strings.HasPrefix(d, "6011") || strings.HasPrefix(d, "65") || (d[:3] >= "644" && d[:3] <= "649")):
		validPrefix = true
	case n == 14 && (strings.HasPrefix(d, "36") || strings.HasPrefix(d, "38") || (d[:3] >= "300" && d[:3] <= "305")):
		validPrefix = true
	case n == 16 && d[:4] >= "3528" && d[:4] <= "3589":
		validPrefix = true
	case strings.HasPrefix(d, "62") && n >= 16 && n <= 19:
		// UnionPay
		validPrefix = true
	}
	if !validPrefix {
		return false
	}
	return ValidLuhn(d)
}

// ValidABARouting checks the 9-digit US ABA routing number weighted mod-10 checksum
// and valid Federal Reserve routing symbol range.
func ValidABARouting(raw string) bool {
	d := DigitsOnly(raw)
	if len(d) != 9 {
		return false
	}
	prefix, err := strconv.Atoi(d[:2])
	if err != nil {
		return false
	}
	validPrefix := (prefix >= 0 && prefix <= 12) ||
		(prefix >= 21 && prefix <= 32) ||
		(prefix >= 61 && prefix <= 72) ||
		prefix == 80
	if !validPrefix {
		return false
	}
	weights := [9]int{3, 7, 1, 3, 7, 1, 3, 7, 1}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(d[i]-'0') * weights[i]
	}
	return sum != 0 && sum%10 == 0
}

// ValidIBAN validates IBAN format and ISO 13616 mod-97 checksum.
func ValidIBAN(raw string) bool {
	clean := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(raw, " ", ""), "-", ""))
	if len(clean) < 15 || len(clean) > 34 {
		return false
	}
	if clean[0] < 'A' || clean[0] > 'Z' || clean[1] < 'A' || clean[1] > 'Z' {
		return false
	}
	if clean[2] < '0' || clean[2] > '9' || clean[3] < '0' || clean[3] > '9' {
		return false
	}
	rearranged := clean[4:] + clean[:4]
	var numStr strings.Builder
	numStr.Grow(len(rearranged) * 2)
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			numStr.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			numStr.WriteString(strconv.Itoa(int(c-'A') + 10))
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(numStr.String(), 10)
	if !ok {
		return false
	}
	mod := new(big.Int).Mod(n, big.NewInt(97))
	return mod.Int64() == 1
}

// ValidSSN validates a US Social Security Number structure (excluding reserved/impossible areas).
func ValidSSN(raw string) bool {
	d := DigitsOnly(raw)
	if len(d) != 9 {
		return false
	}
	area, _ := strconv.Atoi(d[0:3])
	group, _ := strconv.Atoi(d[3:5])
	serial, _ := strconv.Atoi(d[5:9])
	if area == 0 || area == 666 || area >= 900 {
		return false
	}
	if group == 0 || serial == 0 {
		return false
	}
	if d == "078051120" || d == "219099999" || d == "123456789" {
		return false
	}
	return true
}

// ValidITIN validates a US Individual Taxpayer Identification Number (9XX-50..99-XXXX).
func ValidITIN(raw string) bool {
	d := DigitsOnly(raw)
	if len(d) != 9 || d[0] != '9' {
		return false
	}
	grp, _ := strconv.Atoi(d[3:5])
	return (grp >= 50 && grp <= 65) || (grp >= 70 && grp <= 88) || (grp >= 90 && grp <= 92) || (grp >= 94 && grp <= 99)
}

var validEINPrefixes = map[string]bool{
	"01": true, "02": true, "03": true, "04": true, "05": true, "06": true,
	"10": true, "11": true, "12": true, "13": true, "14": true, "15": true, "16": true,
	"20": true, "21": true, "22": true, "23": true, "24": true, "25": true, "26": true, "27": true,
	"30": true, "32": true, "33": true, "34": true, "35": true, "36": true, "37": true, "38": true, "39": true,
	"40": true, "41": true, "42": true, "43": true, "44": true, "45": true, "46": true, "47": true, "48": true,
	"50": true, "51": true, "52": true, "53": true, "54": true, "55": true, "56": true, "57": true, "58": true, "59": true,
	"60": true, "61": true, "62": true, "63": true, "64": true, "65": true, "66": true, "67": true, "68": true,
	"71": true, "72": true, "73": true, "74": true, "75": true, "76": true, "77": true,
	"80": true, "81": true, "82": true, "83": true, "84": true, "85": true, "86": true, "87": true, "88": true,
	"90": true, "91": true, "92": true, "93": true, "94": true, "95": true, "98": true, "99": true,
}

// ValidEIN validates IRS campus prefix + 9 digits.
func ValidEIN(raw string) bool {
	d := DigitsOnly(raw)
	if len(d) != 9 {
		return false
	}
	return validEINPrefixes[d[:2]]
}

// ValidNPI checks a 10-digit US National Provider Identifier using the 80840-prefixed Luhn checksum.
func ValidNPI(raw string) bool {
	d := DigitsOnly(raw)
	if len(d) != 10 {
		return false
	}
	if d[0] != '1' && d[0] != '2' {
		return false
	}
	return ValidLuhn("80840" + d)
}

// ValidDEA checks a 9-character US DEA registration number checksum.
func ValidDEA(raw string) bool {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) != 9 {
		return false
	}
	if !strings.ContainsRune("ABCDEFGHJKLMNPRSTUX", rune(s[0])) {
		return false
	}
	if s[1] < 'A' || s[1] > 'Z' {
		return false
	}
	for i := 2; i < 9; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	d1 := int(s[2] - '0')
	d2 := int(s[3] - '0')
	d3 := int(s[4] - '0')
	d4 := int(s[5] - '0')
	d5 := int(s[6] - '0')
	d6 := int(s[7] - '0')
	check := int(s[8] - '0')
	sum := (d1 + d3 + d5) + 2*(d2+d4+d6)
	return sum%10 == check
}

// ShannonEntropy computes bits/character entropy for high-entropy secret detection.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	invLen := 1.0 / float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * invLen
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// NormalizeForScan strips all Unicode Cf (format/zero-width/bidi) characters, variation selectors,
// and converts fullwidth ASCII and mathematical digits into plain ASCII.
func NormalizeForScan(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Cf, r):
			// Strips \u200b-\u200f, \u202a-\u202e, \u2060-\u206f, \ufeff, \u00ad, etc.
			continue
		case r == '\u180e' || r == '\u034f' || (r >= 0xFE00 && r <= 0xFE0F):
			continue
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
		case r >= 0x1D7CE && r <= 0x1D7FF:
			// Mathematical bold/double-struck/sans/monospace digits (5 blocks of 10)
			b.WriteByte('0' + byte((r-0x1D7CE)%10))
		case r == '\u2010' || r == '\u2011' || r == '\u2012' || r == '\u2013' || r == '\u2014' || r == '\u2212':
			b.WriteByte('-')
		case r == '\u2018' || r == '\u2019' || r == '\u201a' || r == '\u201b' || r == '\u2032':
			// Curly single quotes are apostrophe slug separators
			// in the shadow copy (jane\u2019public).
			b.WriteByte('\'')
		case r == '\u201c' || r == '\u201d' || r == '\u201e' || r == '\u201f' || r == '\u2033':
			b.WriteByte('"')
		case unicode.IsSpace(r) && r != '\n' && r != '\r' && r != '\t':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// LossyPercentDecode decodes valid %XX hex escapes without aborting if an unrelated stray '%'
// (such as "100% done") appears elsewhere in the string.
func LossyPercentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi := fromHex(s[i+1])
			lo := fromHex(s[i+2])
			if hi >= 0 && lo >= 0 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func fromHex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}
