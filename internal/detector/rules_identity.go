package detector

import (
	"regexp"
	"strings"
)

var (
	einCtxRe      = regexp.MustCompile(`(?i)\b(?:ein|fein|tax\s*id|employer\s+id|tin|w-?9|1099|irs)\b`)
	passportCtxRe = regexp.MustCompile(`(?i)\b(?:passport(?:\s*(?:no|num|number|#))?)\b`)
	dlCtxRe       = regexp.MustCompile(`(?i)\b(?:driver'?s?\s*licen[sc]e|dl\s*(?:no|num|number|#)?|state\s*id)\b`)
	dobCtxRe      = regexp.MustCompile(`(?i)\b(?:dob|date\s+of\s+birth|birth\s*date|born\s+on)\b`)
	ssnCtxRe      = regexp.MustCompile(`(?i)\b(?:ssn|social\s+security|ss#)\b`)
)

func identityRules() []regexRule {
	return []regexRule{
		{
			// Dashed US SSN (handles optional non-digit prefix like id_412-34-5678).
			id:       "identity_us_ssn",
			category: CatIdentity,
			re:       regexp.MustCompile(`(?:^|[^0-9])(\d{3}-\d{2}-\d{4})(?:$|[^0-9])`),
			group:    1,
			validate: func(val, _ string) bool {
				return ValidSSN(val)
			},
		},
		{
			// Undashed 9-digit SSN in explicit SSN context (including "SSN is 412345678" and "SS# 412345678").
			id:       "identity_us_ssn_contextual",
			category: CatIdentity,
			re:       regexp.MustCompile(`(?i)(?:ssn|social\s+security(?:\s*(?:no|num|number|#))?|ss#)\s*(?:is|[:=#-])?\s*(\d{9})\b`),
			group:    1,
			validate: func(val, _ string) bool {
				return ValidSSN(val)
			},
		},
		{
			// US ITIN (9XX-50..99-XXXX)
			id:       "identity_us_itin",
			category: CatIdentity,
			re:       regexp.MustCompile(`(?:^|[^0-9])(9\d{2}-[5-9]\d-\d{4})(?:$|[^0-9])`),
			group:    1,
			validate: func(val, ctx string) bool {
				return ValidITIN(val) && (ssnCtxRe.MatchString(ctx) || einCtxRe.MatchString(ctx) || strings.Contains(strings.ToLower(ctx), "itin"))
			},
		},
		{
			// US EIN (XX-XXXXXXX) with IRS prefix validation + tax/entity context.
			id:       "identity_us_ein",
			category: CatIdentity,
			re:       regexp.MustCompile(`(?:^|[^0-9])(\d{2}-\d{7})(?:$|[^0-9])`),
			group:    1,
			validate: func(val, ctx string) bool {
				return ValidEIN(val) && einCtxRe.MatchString(ctx)
			},
		},
		{
			// Passport number in passport context.
			id:       "identity_passport",
			category: CatIdentity,
			re:       regexp.MustCompile(`(?i)\bpassport(?:\s*(?:no|num|number|#))?\s*(?:is|[:=#-])?\s*([A-Z0-9]{6,10})\b`),
			group:    1,
			validate: func(val, ctx string) bool {
				hasDigit := false
				for i := 0; i < len(val); i++ {
					if val[i] >= '0' && val[i] <= '9' {
						hasDigit = true
						break
					}
				}
				return hasDigit && passportCtxRe.MatchString(ctx)
			},
		},
		{
			// Driver's license in explicit DL context.
			id:       "identity_drivers_license",
			category: CatIdentity,
			re:       regexp.MustCompile(`(?i)\b(?:driver'?s?\s*licen[sc]e|dl)\s*(?:no|num|number|#)?\s*(?:is|[:=#-])?\s*([A-Z0-9-]{6,15})\b`),
			group:    1,
			validate: func(val, ctx string) bool {
				hasDigit := false
				for i := 0; i < len(val); i++ {
					if val[i] >= '0' && val[i] <= '9' {
						hasDigit = true
						break
					}
				}
				return hasDigit && dlCtxRe.MatchString(ctx)
			},
		},
		{
			// Explicit Date of Birth field (numeric or written month dates like July 19, 1984).
			id:       "identity_dob",
			category: CatIdentity,
			re:       regexp.MustCompile(`(?i)\b(?:dob|date\s+of\s+birth|birth\s*date|born\s+on)\s*(?:is|[:=#-])?\s*(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4})\b`),
			group:    1,
			validate: func(_, ctx string) bool {
				return dobCtxRe.MatchString(ctx)
			},
		},
		// Contact PII (redacted in cloud_gated workflows, local-safe in local_only).
		{
			id:       "pii_email",
			category: CatPIIContact,
			re:       regexp.MustCompile(`\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24})\b`),
			group:    1,
			validate: func(val, _ string) bool {
				lv := strings.ToLower(val)
				for _, safe := range []string{"@example.com", "@example.org", "@example.net", "@localhost", "@test.local", "@mock.local"} {
					if strings.HasSuffix(lv, safe) {
						return false
					}
				}
				return true
			},
		},
		{
			id:       "pii_us_phone",
			category: CatPIIContact,
			re:       regexp.MustCompile(`(?:\+1[-.\s]?)?\(?\b([2-9]\d{2})\)?[-.\s]([2-9]\d{2})[-.\s](\d{4})\b`),
			group:    0,
			validate: func(val, ctx string) bool {
				d := DigitsOnly(val)
				if len(d) == 11 && d[0] == '1' {
					d = d[1:]
				}
				if len(d) != 10 {
					return false
				}
				if d[3:6] == "555" && d[6:8] == "01" {
					return false
				}
				if strings.Contains(val, ".") && !strings.Contains(strings.ToLower(ctx), "phone") && !strings.Contains(strings.ToLower(ctx), "call") && !strings.Contains(strings.ToLower(ctx), "tel") {
					return false
				}
				return true
			},
		},
		{
			id:       "pii_street_address",
			category: CatPIIContact,
			re:       regexp.MustCompile(`\b(\d{1,6}\s+(?:[NSEW]\.?\s+)?[A-Z][a-zA-Z0-9.'-]+(?:\s+[A-Z][a-zA-Z0-9.'-]+){0,3}\s+(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|Drive|Dr|Lane|Ln|Court|Ct|Way|Place|Pl|Circle|Cir|Parkway|Pkwy|Terrace|Ter)\.?)(?:,\s*[A-Z][a-zA-Z\s]+,?\s*[A-Z]{2}\s*\d{5}(?:-\d{4})?)?\b`),
			group:    0,
		},
	}
}
