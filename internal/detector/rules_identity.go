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
			re:       regexp.MustCompile(`(?:\+1[-.\s]?)?\(?\b([2-9]\d{2})\)?[-.\s/]([2-9]\d{2})[-.\s/](\d{4})\b`),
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
				return validNANP(d)
			},
		},
		{
			id:       "pii_street_address",
			category: CatPIIContact,
			re:       regexp.MustCompile(`\b(\d{1,6}\s+(?:[NSEW]\.?\s+)?[A-Z][a-zA-Z0-9.'-]+(?:\s+[A-Z][a-zA-Z0-9.'-]+){0,3}\s+(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|Drive|Dr|Lane|Ln|Court|Ct|Way|Place|Pl|Circle|Cir|Parkway|Pkwy|Terrace|Ter)\.?)(?:,\s*[A-Z][a-zA-Z\s]+,?\s*[A-Z]{2}\s*\d{5}(?:-\d{4})?)?\b`),
			group:    0,
		},
		{
			id: "identity_us_ssn_spaced", category: CatIdentity,
			re: regexp.MustCompile(`(?:^|[^0-9])(\d{3}[ ]\d{2}[ ]\d{4})(?:$|[^0-9])`), group: 1,
			validate: func(val, _ string) bool { return ValidSSN(val) },
		},
		{
			// Dotted / mixed-separator / slashed SSN (412.34.5678, 412-34 5678).
			id: "identity_us_ssn_dotted", category: CatIdentity,
			re: regexp.MustCompile(`(?:^|[^0-9])(\d{3}[./ ]\d{2}[./ -]\d{4}|\d{3}-\d{2}[./ ]\d{4})(?:$|[^0-9])`), group: 1,
			validate: func(val, _ string) bool { return ValidSSN(val) },
		},
		{
			// Bare 9-digit SSN with valid SSA structure. ABA-valid numbers are
			// left to the finance routing rule; account/order context is left
			// to finance rules so order numbers are not diverted as identity.
			id: "identity_us_ssn_bare", category: CatIdentity,
			re: regexp.MustCompile(`(?:^|[^0-9])(\d{9})(?:$|[^0-9])`), group: 1,
			validate: func(val, ctx string) bool {
				if !ValidSSN(val) || ValidABARouting(val) {
					return false
				}
				before := strings.ToLower(contextBefore(ctx, val, 48))
				for _, kw := range []string{"routing", "aba", "account", "acct", "invoice", "order", "tracking", "confirmation", "ein", "tin"} {
					if strings.Contains(before, kw) {
						return false
					}
				}
				return true
			},
		},
		{
			// Bare date of birth: ISO, US numeric, compact YYYYMMDD, written month.
			// Masking (not blocking); in auto mode identity still diverts local.
			id: "identity_dob_bare", category: CatIdentity,
			re: regexp.MustCompile(`(?:^|[^0-9])(\d{4}[-/]\d{2}[-/]\d{2}|\d{1,2}[/.-]\d{1,2}[/.-]\d{4}|\d{1,2}/\d{1,2}/\d{2}|\d{4}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))(?:$|[^0-9])`), group: 1,
			validate: func(val, ctx string) bool {
				if !validBareDOB(val) {
					return false
				}
				// ISO datetime timestamps are not DOBs.
				if i := strings.Index(ctx, val); i >= 0 {
					rest := ctx[i+len(val):]
					if len(rest) >= 2 && (rest[0] == 'T' || rest[0] == 't') && rest[1] >= '0' && rest[1] <= '9' {
						return false
					}
				}
				return true
			},
		},
		{
			id: "identity_dob_bare_written", category: CatIdentity,
			re: regexp.MustCompile(`(?i)\b((?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?[\s-]+\d{1,2}(?:st|nd|rd|th)?,?[\s-]+\d{4}|\d{1,2}(?:st|nd|rd|th)?[\s-]+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?,?[\s-]+\d{4})\b`), group: 1,
			validate: func(val, _ string) bool { return validWrittenDOB(val) },
		},
		{
			// Bare 10-digit NANP phone, optional country code.
			id: "pii_us_phone_bare", category: CatPIIContact,
			re: regexp.MustCompile(`(?:^|[^0-9])(\+?1[2-9]\d{2}[2-9]\d{6}|[2-9]\d{2}[2-9]\d{6})(?:$|[^0-9])`), group: 1,
			validate: func(val, ctx string) bool {
				d := DigitsOnly(val)
				if len(d) == 11 && d[0] == '1' {
					d = d[1:]
				}
				if len(d) != 10 || !validNANP(d) {
					return false
				}
				before := strings.ToLower(contextBefore(ctx, val, 48))
				for _, kw := range []string{"order", "invoice", "tracking", "confirmation", "account", "acct", "card"} {
					if strings.Contains(before, kw) {
						return false
					}
				}
				return true
			},
		},
		{
			// Parenthesized area code with no separator: (206)2345678.
			id: "pii_us_phone_paren", category: CatPIIContact,
			re: regexp.MustCompile(`\(([2-9]\d{2})\)\s*([2-9]\d{2})[-. ]?(\d{4})\b`), group: 0,
			validate: func(val, _ string) bool { return validNANP(DigitsOnly(val)) },
		},
		{
			// Lowercase / mixed-case street address + optional city/state/ZIP.
			id: "pii_street_address_lower", category: CatPIIContact,
			re: regexp.MustCompile(`(?i)\b(\d{1,6}\s+(?:[nsew]\.?\s+)?[a-z0-9][a-z0-9.'-]*(?:\s+[a-z0-9][a-z0-9.'-]*){0,3}\s+(?:street|st|avenue|ave|boulevard|blvd|road|rd|drive|dr|lane|ln|court|ct|way|place|pl|circle|cir|parkway|pkwy|terrace|ter|trail|trl|highway|hwy|square|sq)\.?)(?:\s*,\s*[a-z][a-z\s.'-]+,?\s*[a-z]{2}\s*\d{5}(?:-\d{4})?)?\b`), group: 0,
			validate: func(val, _ string) bool { return validStreetAddress(val) },
		},
		{
			id: "pii_po_box", category: CatPIIContact,
			re: regexp.MustCompile(`(?i)\b((?:p\.?\s?o\.?|post\s+office)\s+box\s+\d{1,7}|pob\s+\d{1,7})(?:\s*,\s*[a-z][a-z\s.'-]+,?\s*[a-z]{2}\s*\d{5}(?:-\d{4})?)?\b`), group: 0,
		},
		{
			// City, ST ZIP (any case) with a real USPS state code.
			id: "pii_city_state_zip", category: CatPIIContact,
			re: regexp.MustCompile(`(?i)\b([a-z][a-z.'-]*(?:\s+[a-z][a-z.'-]*){0,3},\s*[a-z]{2}\s+\d{5}(?:-\d{4})?)\b`), group: 1,
			validate: func(val, _ string) bool {
				parts := strings.Fields(strings.ReplaceAll(val, ",", " "))
				if len(parts) < 3 {
					return false
				}
				return usStateCodes[strings.ToUpper(parts[len(parts)-2])]
			},
		},
	}
}

// Person-name rules are appended separately so the pattern pieces stay readable.
func personNameRules() []regexRule {
	sep := `(?:[ \t]+|\r?\n[ \t]*)`
	// Titlecase word incl. Mc/Mac/O'Brien/D'Angelo, accents, hyphenated parts.
	title := `(?:(?:Mc|Mac)\p{Lu}\p{Ll}+|\p{Lu}['’]\p{Lu}\p{Ll}+|\p{Lu}\p{Ll}+(?:['’-]\p{Lu}?\p{Ll}+)*)`
	particle := `(?:(?i:van|von|de|del|della|di|la|le|der|den|ter|ten|bin|ibn|al)` + sep + `){0,2}`
	initial := `\p{Lu}\.?`
	caps := `(?:[A-ZÀ-ÖØ-Þ]['’][A-ZÀ-ÖØ-Þ]{2,20}|[A-ZÀ-ÖØ-Þ]{2,20}(?:['’-][A-ZÀ-ÖØ-Þ]{2,20})?)`
	anyWord := `(?:\p{Lu}\p{Ll}+|\p{Ll}+|[A-ZÀ-ÖØ-Þ]{2,20})(?:['’-](?:\p{Lu}?\p{Ll}+|[A-ZÀ-ÖØ-Þ]{2,20}))*`
	return []regexRule{
		{
			// Titlecase pair/triple: Jane Public, Jane Marie Public, Jane M. Public,
			// Mary-Jane Watson, Sean O'Brien, Ronald McDonald, José García,
			// whitespace/tab/newline split. Stoplist rejects accounting/business bigrams.
			id: "pii_person_name", category: "person",
			re:       regexp.MustCompile(`(` + title + sep + `(?:(?:` + title + `|` + initial + `)` + sep + `)?` + particle + title + `)`),
			group:    1,
			validate: func(val, ctx string) bool { return validPersonName(val) && nameBoundariesOK(val, ctx) },
		},
		{
			// Two-word Titlecase fallback so a rejected triple (Jane Public Records)
			// still masks the pair.
			id: "pii_person_name_pair", category: "person",
			re:       regexp.MustCompile(`(` + title + sep + particle + title + `)`),
			group:    1,
			validate: func(val, ctx string) bool { return validPersonName(val) && nameBoundariesOK(val, ctx) },
		},
		{
			// ALL CAPS: JANE PUBLIC, JANE M PUBLIC.
			id: "pii_person_name_caps", category: "person",
			re:       regexp.MustCompile(`\b(` + caps + sep + `(?:[A-Z]\.?` + sep + `)?` + caps + `)\b`),
			group:    1,
			validate: func(val, _ string) bool { return validPersonName(val) },
		},
		{
			// Lexicon pair in any case: jane public, jane Public, Jane public,
			// mary-jane watson, sean o'brien, josé garcía (accent-folded lookup).
			id: "pii_person_name_lexicon", category: "person",
			re:    regexp.MustCompile(`(` + anyWord + sep + `(?:` + anyWord + sep + `)?` + anyWord + `)`),
			group: 1,
			validate: func(val, ctx string) bool {
				return validLexiconName(val) && nameBoundariesOK(val, ctx)
			},
		},
		{
			// Reversed: Public, Jane / PUBLIC, JANE / public, jane / Public, Jane M.
			id: "pii_person_name_reversed", category: "person",
			re:    regexp.MustCompile(`(` + anyWord + `,[ \t]+` + anyWord + `(?:[ \t]+` + initial + `)?)`),
			group: 1,
			validate: func(val, ctx string) bool {
				return validReversedName(val) && nameBoundariesOK(val, ctx)
			},
		},
		{
			// Strong label (JSON key context arrives as patient_name=value):
			// single names included, any case.
			id: "pii_person_name_labeled", category: "person",
			re:    regexp.MustCompile(`(?i)\b(?:full|first|last|middle|patient|client|customer|employee|applicant|member|child|student|parent|guardian|contact|owner|tenant|borrower|spouse|mother|father|legal|maiden)[_ ]name\s*[:=]\s*"?\(?(` + anyWord + `(?:` + sep + anyWord + `){0,2})`),
			group: 1,
			validate: func(val, ctx string) bool {
				return validLabeledName(val, true) && nameBoundariesOK(val, ctx)
			},
		},
		{
			// Weak label / title: name: Jane, patient Jane Public, Dr. Smith,
			// name=jane (JSON ctx). Single lowercase non-lexicon words rejected
			// unless the label arrived in key=value form.
			id: "pii_person_name_titled", category: "person",
			re:    regexp.MustCompile(`(?i)\b(?:name|patient|client|customer|employee|applicant|member|student|parent|guardian|contact|owner|tenant|borrower|spouse|mother|father|husband|wife|son|daughter|doctor|dr|mr|mrs|ms|miss|mx)\b\.?\s*(?:is|:|=|-)?\s*"?\(?(` + anyWord + `(?:` + sep + anyWord + `){0,2})`),
			group: 1,
			validate: func(val, ctx string) bool {
				// key=value form is strong for person-role labels
				// (patient=..., guardian=...) but bare name= stays weak so
				// {"name":"lookup"} tool/field names are not masked.
				strong := false
				if i := strings.Index(ctx, val); i > 0 {
					prefix := strings.ToLower(strings.TrimSpace(ctx[:i]))
					if strings.HasSuffix(prefix, "=") {
						label := strings.TrimSuffix(prefix, "=")
						if j := strings.LastIndexAny(label, " \t\n{[,\""); j >= 0 {
							label = label[j+1:]
						}
						strong = label != "name"
					}
				}
				return validLabeledName(val, strong) && nameBoundariesOK(val, ctx)
			},
		},
		{
			// snake_case key/value containing a lexicon name: jane_public,
			// Jane_Public, JANE_PUBLIC, jane_public_ssn (captures the name part).
			id: "pii_person_name_snake", category: "person",
			re:    regexp.MustCompile(`\b([A-Za-zÀ-ÿ]{2,20}_[A-Za-zÀ-ÿ]{2,20})`),
			group: 1,
			validate: func(val, _ string) bool {
				parts := strings.Split(val, "_")
				return len(parts) == 2 && lexiconPair(parts[0], parts[1])
			},
		},
		{
			// camelCase / PascalCase containing a lexicon name: janePublic,
			// JanePublic, janePublicSsn (captures the name part).
			id: "pii_person_name_camel", category: "person",
			re:       regexp.MustCompile(`\b([a-zà-ÿ]{2,20}[A-ZÀ-ÖØ-Þ][a-zà-ÿ]{1,20}|[A-ZÀ-ÖØ-Þ][a-zà-ÿ]{1,20}[A-ZÀ-ÖØ-Þ][a-zà-ÿ]{1,20})`),
			group:    1,
			validate: func(val, _ string) bool { return validCamelName(val) },
		},
		{
			// Initial + surname / given + initial: J. Public, Jane P.
			id: "pii_person_name_initial", category: "person",
			re:    regexp.MustCompile(`(\p{Lu}\.?` + sep + title + `|` + title + sep + `\p{Lu}\.)`),
			group: 1,
			validate: func(val, ctx string) bool {
				parts := nameFields(val)
				if len(parts) != 2 {
					return false
				}
				word := parts[0]
				if isInitial(word) {
					word = parts[1]
				}
				nw := normalizeNameWord(word)
				if surnames[nw] || givenNames[nw] {
					return nameBoundariesOK(val, ctx)
				}
				return !nonNameWords[nw] && nameBoundariesOK(val, ctx)
			},
		},
		{
			// Dotted / hyphenated username form: jane.public, jane-public.
			id: "pii_person_name_dotted", category: "person",
			re:    regexp.MustCompile(`\b([A-Za-zÀ-ÿ]{2,20}[.-][A-Za-zÀ-ÿ]{2,20})\b`),
			group: 1,
			validate: func(val, _ string) bool {
				parts := strings.FieldsFunc(val, func(r rune) bool { return r == '.' || r == '-' })
				return len(parts) == 2 && lexiconPair(parts[0], parts[1])
			},
		},
	}
}

// --- helpers ---------------------------------------------------------------

func contextBefore(ctx, val string, n int) string {
	i := strings.Index(ctx, val)
	if i < 0 {
		return ctx
	}
	if i > n {
		return ctx[i-n : i]
	}
	return ctx[:i]
}

// nameBoundariesOK rejects matches glued to identifier characters
// (lookup_vendor, lookupVendor, abcJane) so code identifiers are not masked.
func nameBoundariesOK(val, ctx string) bool {
	i := strings.Index(ctx, val)
	if i < 0 {
		return true
	}
	if i > 0 {
		c := ctx[i-1]
		// Mid-word / acronym tail (the K of "OK. After") is not a name initial.
		if c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return false
		}
	}
	if j := i + len(val); j < len(ctx) {
		c := ctx[j]
		if c == '_' || (c >= '0' && c <= '9') {
			return false
		}
		// camelCase continuation: captured "lookup" of lookupVendor.
		if c >= 'A' && c <= 'Z' {
			return false
		}
	}
	return true
}

func validNANP(d string) bool {
	if len(d) != 10 {
		return false
	}
	if d[0] < '2' || d[3] < '2' {
		return false
	}
	if d[1:3] == "11" || d[4:6] == "11" { // N11 service codes
		return false
	}
	if d[3:6] == "555" && d[6:8] == "01" { // reserved fictional range
		return false
	}
	return true
}

var usStateCodes = func() map[string]bool {
	m := map[string]bool{}
	for _, s := range strings.Fields("AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY AS GU MP PR VI UM") {
		m[s] = true
	}
	return m
}()

func validStreetAddress(val string) bool {
	fields := strings.Fields(strings.ToLower(strings.ReplaceAll(val, ",", " ")))
	if len(fields) < 3 {
		return false
	}
	// Street-name words sit between house number and suffix; reject
	// duration/quantity phrases ("5 day road", "3 mile drive").
	stop := map[string]bool{
		"day": true, "days": true, "mile": true, "miles": true, "minute": true,
		"minutes": true, "hour": true, "hours": true, "year": true, "years": true,
		"block": true, "lot": true, "room": true, "suite": true, "unit": true,
		"page": true, "line": true, "step": true, "phase": true, "level": true,
		"floor": true, "chapter": true, "section": true, "figure": true,
		"table": true, "process": true, "way": true,
	}
	hasAlpha := false
	for _, w := range fields[1:] {
		w = strings.Trim(w, ".")
		if stop[w] {
			return false
		}
		for _, r := range w {
			if r >= 'a' && r <= 'z' {
				hasAlpha = true
			}
		}
	}
	return hasAlpha
}

func daysInMonth(y, m int) int {
	switch m {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if y%4 == 0 && (y%100 != 0 || y%400 == 0) {
			return 29
		}
		return 28
	}
	return 0
}

func validYMD(y, m, d int) bool {
	return y >= 1900 && y <= 2026 && m >= 1 && m <= 12 && d >= 1 && d <= daysInMonth(y, m)
}

func atoiSafe(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return -1
		}
		n = n*10 + int(s[i]-'0')
	}
	return n
}

func validBareDOB(val string) bool {
	switch {
	case len(val) == 10 && (val[4] == '-' || val[4] == '/'): // ISO
		return validYMD(atoiSafe(val[0:4]), atoiSafe(val[5:7]), atoiSafe(val[8:10]))
	case len(val) == 8 && !strings.ContainsAny(val, "/-"): // YYYYMMDD
		return validYMD(atoiSafe(val[0:4]), atoiSafe(val[4:6]), atoiSafe(val[6:8]))
	default:
		parts := strings.FieldsFunc(val, func(r rune) bool { return r == '/' || r == '-' || r == '.' })
		if len(parts) != 3 {
			return false
		}
		y := atoiSafe(parts[2])
		if len(parts[2]) == 2 {
			if y <= 26 {
				y += 2000
			} else {
				y += 1900
			}
		}
		return validYMD(y, atoiSafe(parts[0]), atoiSafe(parts[1]))
	}
}

var monthByName = map[string]int{
	"jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3,
	"apr": 4, "april": 4, "may": 5, "jun": 6, "june": 6, "jul": 7, "july": 7,
	"aug": 8, "august": 8, "sep": 9, "sept": 9, "september": 9, "oct": 10,
	"october": 10, "nov": 11, "november": 11, "dec": 12, "december": 12,
}

func validWrittenDOB(val string) bool {
	fields := strings.Fields(strings.ToLower(strings.NewReplacer(",", " ", ".", "", "-", " ").Replace(val)))
	if len(fields) != 3 {
		return false
	}
	stripOrd := func(s string) string {
		for _, suf := range []string{"st", "nd", "rd", "th"} {
			s = strings.TrimSuffix(s, suf)
		}
		return s
	}
	if m, ok := monthByName[fields[0]]; ok {
		return validYMD(atoiSafe(fields[2]), m, atoiSafe(stripOrd(fields[1])))
	}
	if m, ok := monthByName[fields[1]]; ok {
		return validYMD(atoiSafe(fields[2]), m, atoiSafe(stripOrd(fields[0])))
	}
	return false
}

// --- person-name validation -------------------------------------------------

// nonNameWords (lowercase, accent-folded) are words that make a Titlecase /
// CAPS sequence a phrase, not a person: accounting, business, calendar,
// geography, and generic document vocabulary. This is the false-positive
// brake for the generic (non-lexicon) name rules.
var nonNameWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday
street avenue road drive lane court boulevard place circle parkway terrace trail highway square
united states america new york san los las fort mount lake port city county state north south east west central
the this that these those please thank thanks hello dear best regards sincerely welcome goodbye
google microsoft apple amazon meta open source artificial intelligence machine learning data cloud
high school middle elementary college university hospital medical center centre office building
accounts payable receivable general ledger balance sheet income statement cash flow retained earnings
trial journal entry entries chart fiscal quarter annual monthly weekly daily report reports total
subtotal grand net gross profit loss margin budget forecast actual variance period amount amounts
due date dates invoice invoices payment payments customer customers vendor vendors employee employees
payroll tax taxes expense expenses revenue revenues asset assets liability liabilities equity capital
depreciation amortization accrued accrual prepaid inventory cost costs sales purchase purchases order
orders billing account accounting bookkeeping audit auditor bank banking credit debit card cards loan
loans mortgage interest principal return returns refund refunds charge charges fee fees price prices
department division team group groups company companies business businesses service services product
products project projects system systems information management manager managers director directors
officer officers president chief executive assistant coordinator specialist representative agent agents
broker brokers owner owners member members client clients patient patients student students parent
parents child children teacher teachers director principal nurse doctor clinic health care insurance
policy policies claim claims benefit benefits salary wages hourly overtime vacation holiday holidays
first second third last next previous current prior following above below number numbers code codes
type types status description descriptions note notes memo reference subject address addresses zip
country phone email name names title titles version release update updates feature features bug bugs
issue issues error errors warning warnings success failure failed passed complete completed pending
approved approval review reviews meeting meetings schedule schedules calendar event events training
session sessions program programs process processes procedure procedures guideline guidelines standard
standards quality assurance technical support customer service human resources real estate property
management software engineering hardware network security privacy terms conditions agreement agreements
contract contracts proposal proposals presentation presentations document documents file files folder
folders page pages chapter chapters section sections figure figures table tables list lists item items
detail details summary summaries overview introduction conclusion appendix contents index glossary
morning afternoon evening night today tomorrow yesterday week weeks month months year years time times
day days hour hours minute minutes second seconds start started end ended beginning final initial
main major minor primary secondary internal external public private personal general special specific
available required optional default custom standard advanced basic premium free trial paid subscription
plan plans option options setting settings configuration configurations account user users admin
administrator role roles permission permissions access login logout password passwords username
home house room rooms unit units floor floors level levels suite suites apartment apartments condo
townhouse duplex village town township borough district region regions area areas zone zones
national federal state local global international american english spanish french german
kingdom republic empire union league association society foundation institute institution organization
organisation committee council board commission bureau agency department ministry office administration
result results reply replies response responses after before only once again then when while
`) {
		m[w] = true
	}
	return m
}()

var nonNamePhrases = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range []string{
		"accounts payable", "accounts receivable", "general ledger", "balance sheet",
		"income statement", "cash flow", "retained earnings", "trial balance",
		"journal entry", "chart of accounts", "fiscal year", "year end", "month end",
		"quarter end", "tax return", "sales tax", "payroll tax", "bank account",
		"credit card", "debit card", "real estate", "property management",
		"human resources", "customer service", "technical support",
		"project management", "product management", "software engineering",
		"machine learning", "artificial intelligence", "open source",
		"data center", "cloud computing", "user interface", "user experience",
		"quality assurance", "business development", "account manager",
		"new york", "san francisco", "los angeles", "united states",
		"high school", "middle school", "elementary school",
	} {
		m[p] = true
	}
	return m
}()

var nameParticles = map[string]bool{
	"van": true, "von": true, "de": true, "del": true, "della": true, "di": true,
	"la": true, "le": true, "der": true, "den": true, "ter": true, "ten": true,
	"bin": true, "ibn": true, "al": true,
}

func foldAccents(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case 'à', 'á', 'â', 'ã', 'ä', 'å', 'ā', 'ă', 'ą':
			b.WriteByte('a')
		case 'ç', 'ć', 'č':
			b.WriteByte('c')
		case 'ď', 'đ':
			b.WriteByte('d')
		case 'è', 'é', 'ê', 'ë', 'ē', 'ĕ', 'ė', 'ę', 'ě':
			b.WriteByte('e')
		case 'ì', 'í', 'î', 'ï', 'ĩ', 'ī', 'ı':
			b.WriteByte('i')
		case 'ł':
			b.WriteByte('l')
		case 'ñ', 'ń', 'ň':
			b.WriteByte('n')
		case 'ò', 'ó', 'ô', 'õ', 'ö', 'ø', 'ō', 'ő':
			b.WriteByte('o')
		case 'ŕ', 'ř':
			b.WriteByte('r')
		case 'ś', 'š', 'ş':
			b.WriteByte('s')
		case 'ť':
			b.WriteByte('t')
		case 'ù', 'ú', 'û', 'ü', 'ũ', 'ū', 'ű', 'ů':
			b.WriteByte('u')
		case 'ý', 'ÿ':
			b.WriteByte('y')
		case 'ź', 'ż', 'ž':
			b.WriteByte('z')
		case 'æ':
			b.WriteString("ae")
		case 'œ':
			b.WriteString("oe")
		case 'ß':
			b.WriteString("ss")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeNameWord(w string) string {
	w = strings.Trim(w, ".,\"'’()")
	w = foldAccents(strings.ToLower(w))
	w = strings.ReplaceAll(w, "'", "")
	w = strings.ReplaceAll(w, "’", "")
	return w
}

func nameFields(val string) []string {
	return strings.Fields(strings.ReplaceAll(val, ",", " "))
}

func isInitial(w string) bool {
	w = strings.TrimSuffix(w, ".")
	return len([]rune(w)) == 1
}

// validPersonName is the generic Titlecase/CAPS brake: every non-initial,
// non-particle word must escape the phrase stoplist.
func validPersonName(val string) bool {
	parts := nameFields(val)
	if len(parts) < 2 {
		return false
	}
	if lexiconPair(parts[0], parts[len(parts)-1]) {
		return true
	}
	norm := make([]string, 0, len(parts))
	for _, w := range parts {
		if isInitial(w) || nameParticles[normalizeNameWord(w)] {
			continue
		}
		nw := normalizeNameWord(w)
		// Hyphenated parts are checked individually (Smith-Jones, Mary-Jane).
		for _, hp := range strings.Split(nw, "-") {
			if hp == "" || nonNameWords[hp] {
				return false
			}
		}
		norm = append(norm, nw)
	}
	if len(norm) < 2 {
		return false
	}
	return !nonNamePhrases[strings.Join(norm, " ")]
}

func lexiconPair(first, last string) bool {
	f, l := normalizeNameWord(first), normalizeNameWord(last)
	// Hyphenated: check each part (mary-jane -> mary, smith-jones -> smith).
	firstOK := givenNames[f]
	for _, hp := range strings.Split(f, "-") {
		if givenNames[hp] {
			firstOK = true
		}
	}
	lastOK := surnames[l]
	for _, hp := range strings.Split(l, "-") {
		if surnames[hp] {
			lastOK = true
		}
	}
	if nonNameWords[f] || nonNameWords[l] {
		// Lexicon wins for genuine name-words (e.g. "public" is stoplisted
		// as an adjective but is the canary surname; "may" likewise).
		if !(firstOK && lastOK) {
			return false
		}
	}
	return firstOK && lastOK
}

func validLexiconName(val string) bool {
	parts := nameFields(val)
	// Drop particles/initials from the middle.
	var words []string
	for _, w := range parts {
		if isInitial(w) || nameParticles[normalizeNameWord(w)] {
			continue
		}
		words = append(words, w)
	}
	if len(words) < 2 || len(words) > 3 {
		return false
	}
	if !lexiconPair(words[0], words[len(words)-1]) {
		return false
	}
	if len(words) == 3 && nonNameWords[normalizeNameWord(words[1])] {
		return false
	}
	return true
}

func validReversedName(val string) bool {
	comma := strings.Index(val, ",")
	if comma < 0 {
		return false
	}
	last := strings.TrimSpace(val[:comma])
	rest := nameFields(val[comma+1:])
	if len(rest) == 0 {
		return false
	}
	first := rest[0]
	// Lexicon reversed (public, jane) or generic Titlecase/CAPS reversed
	// (Public, Jane) with the stoplist brake; state names are stoplisted
	// via geography words only partially, so also reject US state names.
	if stateNames[normalizeNameWord(last)] || stateNames[normalizeNameWord(first)] {
		return false
	}
	if lexiconPair(first, last) {
		return true
	}
	// Generic (non-lexicon) reversed names must be Titlecase/CAPS on both
	// sides. Without this, every lowercase comma pair in ordinary prose
	// ("result, reply") masked as a person: 1,804 redactions in one gated
	// First Mate request (Dec 31 2026). Lexicon reversed stays any-case.
	for _, w := range []string{first, last} {
		upper := false
		for _, r := range w {
			upper = r >= 65 && r <= 90 || r > 127
			break
		}
		if !upper {
			return false
		}
	}
	return validPersonName(first + " " + last)
}

var stateNames = func() map[string]bool {
	m := map[string]bool{}
	for _, s := range strings.Fields("alabama alaska arizona arkansas california colorado connecticut delaware florida georgia hawaii idaho illinois indiana iowa kansas kentucky louisiana maine maryland massachusetts michigan minnesota mississippi missouri montana nebraska nevada hampshire jersey mexico carolina dakota ohio oklahoma oregon pennsylvania rhode island tennessee texas utah vermont virginia washington wisconsin wyoming columbia") {
		m[s] = true
	}
	return m
}()

func validLabeledName(val string, strong bool) bool {
	parts := nameFields(val)
	if len(parts) == 0 || len(parts) > 3 {
		return false
	}
	for _, w := range parts {
		nw := normalizeNameWord(w)
		if nw == "" || nonNameWords[nw] && !givenNames[nw] && !surnames[nw] {
			return false
		}
	}
	if len(parts) >= 2 {
		if strong || lexiconPair(parts[0], parts[len(parts)-1]) {
			return true
		}
		// Weak label prose ("patient presented with fever") must not mask:
		// every word must be Titlecase/CAPS.
		for _, w := range parts {
			for _, r := range w {
				if r >= 'a' && r <= 'z' {
					return false
				}
				break
			}
		}
		return true
	}
	// Single name: strong label accepts any word; weak label needs
	// Titlecase/CAPS or a lexicon hit ("patient presented" must not mask).
	if strong {
		return true
	}
	w := parts[0]
	if givenNames[normalizeNameWord(w)] || surnames[normalizeNameWord(w)] {
		return true
	}
	for _, r := range w {
		return r >= 'A' && r <= 'Z' || r > 127
	}
	return false
}

func validCamelName(val string) bool {
	runes := []rune(val)
	for i := 1; i < len(runes); i++ {
		r := runes[i]
		if r >= 'A' && r <= 'Z' || r >= 0xC0 && r <= 0xDE && r != 0xD7 {
			return lexiconPair(string(runes[:i]), string(runes[i:]))
		}
	}
	return false
}

var givenNames = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
james mary john patricia robert jennifer michael linda william elizabeth david barbara
richard susan joseph jessica thomas sarah charles karen daniel nancy matthew lisa
donald betty mark margaret paul sandra andrew ashley joshua kimberly kenneth emily
kevin michelle brian dorothy george amanda timothy melissa ronald deborah anthony
stephanie jason rebecca jeffrey sharon ryan laura jacob cynthia gary kathleen nicholas
amy eric angela jonathan shirley stephen anna larry brenda justin pamela scott emma
brandon nicole benjamin helen samuel samantha gregory katherine alexander christine
patrick debra jack rachel dennis carolyn jerry janet tyler aaron maria jose olivia
adam heather nathan diane zachary julie kyle joyce noah evelyn ethan judith jeremy
andrea harold hannah keith megan roger cheryl arthur jacqueline ralph martha lawrence
madison jordan teresa bryan gloria billy ann bruce kathryn gabriel abigail logan
sophia alan joan juan judy albert julia willie grace philip amber wayne evelyn
randy kathleen eugene marilyn russell amber bobby danielle victor abby martin
ernest diana phillip natalie todd brittany jesse alexa craig lori alan rachel
shawn kayla clarence amber philip evelyn chris janet johnny maria jane sean
francois pierre marie jean hans greta lars ingrid kenji yuki hiroshi akiko
ahmed fatima omar layla yusuf aisha priya raj ananya diego lucia mateo sofia
ivan olga dmitri natasha wei fang lei na minjun jiwoo kwame ama chidi ngozi
mateusz zofia lukas emma liam noah ava mia isabella lucas amelia harper elijah
evelyn james benjamin henry alexander owen caleb isaac luke asher jack levi
ezra hudson carter wyatt julian levi gabriel carter isaac luke asher
`) {
		m[w] = true
	}
	return m
}()

var surnames = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
smith johnson williams brown jones garcia miller davis rodriguez martinez hernandez
lopez gonzalez wilson anderson thomas taylor moore jackson martin lee perez thompson
white harris sanchez clark ramirez lewis robinson walker young allen king wright
scott torres nguyen hill flores green adams nelson baker hall rivera campbell
mitchell carter roberts gomez phillips evans turner diaz parker cruz edwards collins
reyes stewart morris morales murphy cook rogers gutierrez ortiz morgan cooper peterson
bailey reed kelly howard ramos kim cox ward richardson watson brooks chavez wood
james bennett gray mendoza ruiz hughes price alvarez castillo sanders patel myers
long ross foster jimenez powell jenkins perry russell sullivan bell coleman butler
henderson barnes gonzales fisher vasquez simmons romero jordan patterson alexander
hamilton graham reynolds griffin wallace moreno west cole hayes bryant herrera gibson
ellis tran medina aguilar stevens murray ford marshall owens harrison fernandez
mcdonald woods washington kennedy wells vargas henry chen freeman webb snyder
public doe obrien macarthur oconnor oneill kowalski nowak novak horvat nagy popov
ivanov smirnov khan ahmed ali hassan ibrahim mohammed singh kumar sharma verma
tanaka suzuki sato nakamura park choi kang wang zhang liu yang huang zhou
wu xu sun zhu guo gao lin luo zheng liang xie song tang han feng deng cao
peng zeng xiao tian dong yuan pan jiang cai cheng wei ding ren jia
mitterrand beethoven dam cruz vega ortega navarro serrano blanco suarez
fischer weber schneider muller huber wagner becker hoffmann schmidt schulz
rossi russo ferrari greco marino moretti conti fitzgerald
`) {
		m[w] = true
	}
	return m
}()
