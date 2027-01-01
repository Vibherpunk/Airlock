package detector

import (
	"regexp"
	"strings"
	"time"
)

var (
	einCtxRe      = regexp.MustCompile(`(?i)\b(?:ein|fein|tax\s*id|employer\s+id|tin|w-?9|1099|irs)\b`)
	passportCtxRe = regexp.MustCompile(`(?i)\b(?:passport(?:\s*(?:no|num|number|#))?)\b`)
	dlCtxRe       = regexp.MustCompile(`(?i)\b(?:driver'?s?\s*licen[sc]e|dl\s*(?:no|num|number|#)?|state\s*id)\b`)
	dobCtxRe      = regexp.MustCompile(`(?i)\b(?:dob|date[\s_]+of[\s_]+birth|birth[\s_]*date|born(?:\s+on)?)\b`)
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
			// Numeric forms include dotted YMD/DMY (1984.07.19,
			// 19.07.1984), YY-MM-DD (84-07-19), underscore
			// (7_19_84) and spaced (7 19 84) dates; the label is
			// what disambiguates the last three, so single-digit
			// and mixed-separator forms the bare rule brakes on
			// still count here.
			id:       "identity_dob",
			category: CatIdentity,
			re:       regexp.MustCompile(`(?i)\b(?:dob|date[\s_]+of[\s_]+birth|birth[\s_]*date|born(?:\s+on)?)\s*(?:is|[:=#_-])?\s*(\d{4}[-/._ ]\d{1,2}[-/._ ]\d{1,2}|\d{1,2}[-/._ ]\d{1,2}[-/._ ]\d{2,4}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4})\b`),
			group:    1,
			validate: func(val, ctx string) bool {
				return dobCtxRe.MatchString(ctx) &&
					(validBareDOB(val) || validWrittenDOB(val))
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
			re:       regexp.MustCompile(`(?:\+1[-.\s_]?)?\(?\b([2-9]\d{2})\)?[-.\s/_]([2-9]\d{2})[-.\s/_](\d{4})\b`),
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
			// Digit-by-digit separated SSN (4 1 2 3 4 5 6 7 8, also . or -).
			id: "identity_us_ssn_digit_spaced", category: CatIdentity,
			re: regexp.MustCompile(`(?:^|[^0-9])(\d(?:[ .-]\d){8})(?:$|[^0-9])`), group: 1,
			validate: validDigitSpacedSSN,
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
			// Bare date of birth: YMD, DMY, and MDY with a
			// four-digit year in single- or double-digit
			// month/day and any mix of [-/._ ] separators
			// (1984-07-19, 1984_7_19, 1984.7.19, 1984-07_19,
			// 19_7_1984, 7.19.1984, 1984 7 19, 1984-07 19),
			// YY-MM-DD (84-07-19), two-digit-year
			// forms (7_19_84, 7 19 84), and compact YYYYMMDD.
			// Masking (not blocking); in auto mode identity
			// still diverts local. Overlap retry: a rejected
			// window inside a dotted version prefix (4.1-1984
			// in gpt-4.1_1984_7_19) must not swallow the real
			// DOB starting inside it, in model fields or
			// ordinary text. The validator brakes keep
			// version shapes (v4_1_2025), version-labelled
			// forms, and recent dated model IDs clean.
			id: "identity_dob_bare", category: CatIdentity,
			re: regexp.MustCompile(`(?:^|[^0-9])(\d{4}[-/._ ]\d{1,2}[-/._ ]\d{1,2}|\d{1,2}[-/._ ]\d{1,2}[-/._ ]\d{4}|\d{1,2}[/.-]\d{1,2}[/.-]\d{2}|\d{1,2}_\d{1,2}_\d{2}|\d{1,2} \d{1,2} \d{2}|\d{4}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))(?:$|[^0-9])`), group: 1,
			overlapRetry: true,
			validateAt:   validBareDOBAt,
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
		{
			// Digit-stream SSN: grouped or digit-by-digit with ANY
			// separator from the mutation class
			// [\s\-._/\\|:;,()\[\]{}+~*] (412|34|5678, 412:34:5678,
			// 412(34)5678, 4;1;2;3;4;5;6;7;8, mixed separators).
			// ValidSSN + longer-stream continuation brake are the
			// validators; a bare separator shape alone never masks.
			id: "identity_us_ssn_digit_stream", category: CatIdentity,
			re: regexp.MustCompile(`(?:^|[^0-9])(\d{3}(?:\s+|\s*[-._/\\|:;,()\[\]{}+~*]\s*)\d{2}(?:\s+|\s*[-._/\\|:;,()\[\]{}+~*]\s*)\d{4}|\d(?:(?:\s+|\s*[-._/\\|:;,()\[\]{}+~*]\s*)\d){8})(?:$|[^0-9])`), group: 1,
			validate: func(val, ctx string) bool {
				return ValidSSN(val) && !separatedDigitRunContinues(val, ctx)
			},
		},
		{
			// Digit-stream phone: grouped or digit-by-digit with the
			// same separator class (206|234|5678, 206:234:5678,
			// [206]234~5678, 2|0|6|2|3|4|5|6|7|8, +1|206|234|5678).
			// NANP validation + continuation brake apply.
			id: "pii_us_phone_digit_stream", category: CatPIIContact,
			re: regexp.MustCompile(`(?:^|[^0-9])((?:\+1(?:\s+|\s*[-._/\\|:;,()\[\]{}+~*]\s*)|1(?:\s+|\s*[-._/\\|:;,()\[\]{}+~*]\s*))?(?:[2-9]\d{2}(?:\s+|\s*[-._/\\|:;,()\[\]{}+~*]\s*)[2-9]\d{2}(?:\s+|\s*[-._/\\|:;,()\[\]{}+~*]\s*)\d{4}|\d(?:(?:\s+|\s*[-._/\\|:;,()\[\]{}+~*]\s*)\d){9}))(?:$|[^0-9])`), group: 1,
			validate: func(val, ctx string) bool {
				d := DigitsOnly(val)
				if len(d) == 11 && d[0] == '1' {
					d = d[1:]
				}
				return len(d) == 10 && validNANP(d) &&
					!separatedDigitRunContinues(val, ctx)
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
			// Lowercase non-lexicon pair (zebedee quuxworth): both words escape
			// the common-prose brake and at least one carries a name signal
			// (surname suffix, rare letter, double letter, name-like ending).
			// Fail-closed masking is reversible via the vault; a leaked name is not.
			id: "pii_person_name_lowercase_rare", category: "person",
			re:    regexp.MustCompile(`(\p{Ll}{4,20}[ \t]+\p{Ll}{4,20})`),
			group: 1,
			validate: func(val, ctx string) bool {
				return validLowercaseRareName(val) && nameBoundariesOK(val, ctx)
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
			// Reversed with punctuation other than a comma:
			// Public; Jane / Public: Jane / Public/Jane /
			// Public (Jane) / Public;Jane. Stricter than the comma
			// form (headings use colons): lexicon, surname/given
			// anchor, or rare-name signal required, and a place
			// pair (Paris; France) never masks.
			id: "pii_person_name_reversed_punct", category: "person",
			re:    regexp.MustCompile(`(` + anyWord + `(?:[ \t]*[;:/][ \t]*|[ \t]*\([ \t]*)` + anyWord + `(?:[ \t]*\))?)`),
			group: 1,
			validate: func(val, ctx string) bool {
				return validReversedPunctName(val) && nameBoundariesOK(val, ctx)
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
						if j := strings.LastIndexAny(label, " \t\n{[,\";?&"); j >= 0 {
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
				return len(parts) == 2 && (lexiconPair(parts[0], parts[1]) || validLowercaseRareName(parts[0]+" "+parts[1]))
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
				return len(parts) == 2 && (lexiconPair(parts[0], parts[1]) || validLowercaseRareName(parts[0]+" "+parts[1]))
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

// dobNow is the clock for DOB bounds; tests pin it. A bare date is a
// plausible DOB only in [1900, today]: future dates are scheduling /
// release dates, pre-1900 dates are historical, and the bound rolls
// with the calendar instead of aging out at a hardcoded year.
var dobNow = time.Now

func validYMD(y, m, d int) bool {
	now := dobNow()
	if y < 1900 || y > now.Year() || m < 1 || m > 12 ||
		d < 1 || d > daysInMonth(y, m) {
		return false
	}
	if y == now.Year() {
		if m > int(now.Month()) {
			return false
		}
		if m == int(now.Month()) && d > now.Day() {
			return false
		}
	}
	return true
}

// modelDateYearOK: a dated model suffix is exempt only for recent
// model years: >= 2020 and within the rolling current-7 window
// (whichever is later). Older date suffixes keep the DOB finding.
func modelDateYearOK(y int) bool {
	floor := dobNow().Year() - 7
	if floor < 2020 {
		floor = 2020
	}
	return y >= floor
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

// The date suffix may be single-digit and mixed-separator
// (gpt-4.1_2025_4_14, gpt-4.1-2025_04-14) exactly like the bare
// DOB forms it exempts; the year floor in DatedModelDateSpan is
// what keeps an old suffix (gpt-4.1_1984_7_19) unexempt.
var modelDateTokenRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9._:/;|~\\=&#@*-]*?)[-_./](\d{4}[-_./]\d{1,2}[-_./]\d{1,2}|\d{8})((?:[-:._][A-Za-z0-9]+)*)$`)

// modelLabelSegments disqualify a dated-ID prefix: a label word in the
// prefix (dob-, patient-1-, client-x-) means the date is attached to a
// person record, not a model.
var modelLabelSegments = map[string]bool{
	"dob": true, "birth": true, "birthday": true, "patient": true,
	"client": true, "customer": true, "employee": true, "applicant": true,
	"member": true, "child": true, "student": true, "parent": true,
	"guardian": true, "contact": true, "owner": true, "tenant": true,
	"borrower": true, "spouse": true, "name": true, "ssn": true,
	"person": true, "identity": true, "record": true, "case": true,
	"user": true, "users": true, "account": true, "accounts": true,
	"userid": true, "username": true, "acct": true, "cust": true,
}

// modelLikePrefix reports whether a dated-ID prefix looks like a model
// name rather than a label or a person slug: it starts with a letter
// and contains a digit or a separator (gpt-4.1, o3, claude-sonnet-4),
// not a single bare word (dob, patient, jane, ernie), carries no label
// segment, and carries no name-slug pair (claude-jane-public).
func modelLikePrefix(prefix string) bool {
	if len(prefix) < 2 {
		return false
	}
	if c := prefix[0]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
		return false
	}
	hasDigit, hasSep := false, false
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '-' || c == '.' || c == '_' || c == '/' || c == ':' || c == ';' || c == '|' || c == '~' ||
			c == '\\' || c == '=' || c == '&' || c == '#' || c == '@' || c == '*':
			hasSep = true
		}
	}
	if !hasDigit && !hasSep {
		return false
	}
	for _, seg := range strings.FieldsFunc(strings.ToLower(prefix), func(r rune) bool {
		switch r {
		case '-', '.', '_', '/', ':', ';', '|', '~', '\\', '=', '&', '#', '@', '*':
			return true
		}
		return false
	}) {
		// Digit-suffixed labels are still labels: customer1, patient1,
		// dob1, user1, account1 (and user-1 / account-1 via the bare
		// segment) never earn the dated-model exemption.
		if modelLabelSegments[strings.TrimRight(seg, "0123456789")] {
			return false
		}
	}
	return !slugHasNamePair(prefix)
}

// DatedModelDateSpan is the single unified model-date exemption used
// by both the detector (bare-DOB brake in text) and the schema walker
// (model-field DOB drop): s is a dated model ID whose date suffix may
// be exempted. Returns the byte span of the date suffix. The suffix
// year must satisfy modelDateYearOK, the month/day must be real, and
// the prefix must be model-like with no name slug.
func DatedModelDateSpan(s string) (int, int, bool) {
	m := modelDateTokenRe.FindStringSubmatchIndex(s)
	if m == nil {
		return 0, 0, false
	}
	prefix, date := s[m[2]:m[3]], s[m[4]:m[5]]
	if !modelLikePrefix(prefix) {
		return 0, 0, false
	}
	var y, mo, d int
	if strings.ContainsAny(date, "-_./") {
		parts, _ := dobParts(date)
		if len(parts) != 3 {
			return 0, 0, false
		}
		y, mo, d = atoiSafe(parts[0]), atoiSafe(parts[1]), atoiSafe(parts[2])
	} else {
		y, mo, d = atoiSafe(date[0:4]), atoiSafe(date[4:6]), atoiSafe(date[6:8])
	}
	if !modelDateYearOK(y) || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) {
		return 0, 0, false
	}
	return m[4], m[5], true
}

// isModelDateToken reports whether val sits inside a dated model ID
// token in ctx, overlapping its exempt date suffix.
func isModelDateToken(ctx, val string) bool {
	i := strings.Index(ctx, val)
	if i < 0 {
		return false
	}
	return isModelDateTokenAt(ctx, val, i)
}

// isModelDateTokenAt is isModelDateToken for a known occurrence
// offset (overlap retries and repeated values must judge the
// occurrence that actually matched, not the first in the window).
func isModelDateTokenAt(ctx, val string, i int) bool {
	start := i
	for start > 0 && !strings.ContainsRune(" \t\r\n\"'`,;()[]{}<>", rune(ctx[start-1])) {
		start--
	}
	end := i + len(val)
	for end < len(ctx) && !strings.ContainsRune(" \t\r\n\"'`,;()[]{}<>", rune(ctx[end])) {
		end++
	}
	token := strings.Trim(ctx[start:end], ".")
	ds, de, ok := DatedModelDateSpan(token)
	if !ok {
		return false
	}
	// The DOB window must overlap the date suffix (gpt-4.1-2025-04-14:
	// the window 4.1-2025 starts before the suffix but overlaps it).
	// token may have lost a trailing dot to Trim; offsets before the
	// suffix are unaffected.
	valStart := i - start
	valEnd := valStart + len(val)
	return valStart < de && valEnd > ds
}

// dobParts splits a numeric date candidate on its separators
// (slash, dash, dot, underscore, space) and returns the parts and
// the separator bytes between them.
func dobParts(val string) ([]string, []byte) {
	var seps []byte
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '/', '-', '.', '_', ' ':
			seps = append(seps, val[i])
		}
	}
	parts := strings.FieldsFunc(val, func(r rune) bool {
		return r == '/' || r == '-' || r == '.' || r == '_' || r == ' '
	})
	return parts, seps
}

// pivotTwoDigitYear maps a two-digit year with the rolling pivot:
// yy up to the current two-digit year is 20yy (validYMD then
// rejects a future date this year); larger yy is 19yy.
func pivotTwoDigitYear(yy int) int {
	if yy <= dobNow().Year()%100 {
		return yy + 2000
	}
	return yy + 1900
}

// validBareDOB parses every numeric DOB shape: YMD with a 4-digit
// year (1984-07-19, 1984.07.19, 1984_07_19), MDY (07/19/1984,
// 7_19_84, 7 19 84), DMY when the first part cannot be a month
// (19.07.1984, 19-07-84), YY-MM-DD when the first part cannot be a
// month or a day-of-month pairing (84-07-19), and compact YYYYMMDD.
func validBareDOB(val string) bool {
	if len(val) == 8 && !strings.ContainsAny(val, "/-._ ") { // YYYYMMDD
		return validYMD(atoiSafe(val[0:4]), atoiSafe(val[4:6]), atoiSafe(val[6:8]))
	}
	parts, _ := dobParts(val)
	if len(parts) != 3 {
		return false
	}
	p0, p1, p2 := atoiSafe(parts[0]), atoiSafe(parts[1]), atoiSafe(parts[2])
	if p0 < 0 || p1 < 0 || p2 < 0 {
		return false
	}
	switch {
	case len(parts[0]) == 4: // YMD
		return validYMD(p0, p1, p2)
	case len(parts[2]) == 4:
		if p0 > 12 && p1 <= 12 { // DMY
			return validYMD(p2, p1, p0)
		}
		return validYMD(p2, p0, p1) // MDY
	case len(parts[2]) == 2 && len(parts[0]) == 2 && p0 > 12 && p1 <= 12 && p2 <= 31:
		// YY-MM-DD (84-07-19): the first part is neither a month
		// nor (paired with a valid month) a plausible DMY day
		// reading the bare rule should prefer over the year.
		return validYMD(pivotTwoDigitYear(p0), p1, p2)
	case len(parts[2]) == 2:
		if p0 > 12 && p1 <= 12 { // DMY, two-digit year
			return validYMD(pivotTwoDigitYear(p2), p1, p0)
		}
		return validYMD(pivotTwoDigitYear(p2), p0, p1) // MDY
	}
	return false
}

// contextWordsBefore returns up to max lowercase alphanumeric words
// immediately before offset i in ctx.
func contextWordsBefore(ctx string, i, max int) []string {
	before := ctx[:i]
	if len(before) > 96 {
		before = before[len(before)-96:]
	}
	fields := strings.FieldsFunc(strings.ToLower(before), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	if len(fields) > max {
		fields = fields[len(fields)-max:]
	}
	return fields
}

// contextWordAfter returns the first lowercase alpha word at or
// after offset j in ctx (skipping spaces and punctuation).
func contextWordAfter(ctx string, j int) string {
	for j < len(ctx) && !(ctx[j] >= 'a' && ctx[j] <= 'z' || ctx[j] >= 'A' && ctx[j] <= 'Z') {
		if ctx[j] >= '0' && ctx[j] <= '9' {
			return ""
		}
		j++
	}
	start := j
	for j < len(ctx) && (ctx[j] >= 'a' && ctx[j] <= 'z' || ctx[j] >= 'A' && ctx[j] <= 'Z') {
		j++
	}
	return strings.ToLower(ctx[start:j])
}

var (
	// Labels that make a dotted/underscore date a version, not a DOB.
	dobVersionLabels = map[string]bool{
		"version": true, "ver": true, "release": true, "build": true,
		"semver": true, "firmware": true, "software": true,
	}
	// Labels that make an ambiguous spaced / YY-MM-DD number run a
	// document or inventory reference, not a DOB.
	dobAmbiguousLabels = map[string]bool{
		"version": true, "ver": true, "release": true, "build": true,
		"semver": true, "firmware": true, "section": true,
		"chapter": true, "page": true, "order": true, "invoice": true,
		"tracking": true, "confirmation": true, "account": true,
		"id": true, "no": true, "number": true, "score": true,
		"room": true, "lot": true, "step": true, "figure": true,
		"table": true, "line": true, "item": true, "quantity": true,
		"qty": true, "total": true, "count": true, "case": true,
		"record": true, "entry": true, "row": true, "column": true,
	}
	// Units after a spaced number run make it a quantity, not a DOB.
	dobUnitWords = map[string]bool{
		"items": true, "units": true, "pages": true, "points": true,
		"rows": true, "columns": true, "bytes": true, "seconds": true,
		"minutes": true, "hours": true, "days": true, "dollars": true,
		"percent": true, "people": true, "students": true,
		"cases": true, "records": true, "entries": true, "files": true,
		"lines": true, "words": true, "characters": true, "kg": true,
		"lb": true, "lbs": true, "miles": true, "km": true,
		"meters": true, "feet": true, "inches": true, "degrees": true,
	}
	dobLabelWords = map[string]bool{
		"dob": true, "born": true, "birth": true, "birthday": true,
	}
)

// validBareDOBAt validates a bare DOB candidate at a known offset,
// with the false-positive brakes for version/model/quantity shapes.
// A DOB label in the preceding words overrides the ambiguous-form
// brakes (the labeled rule normally catches those first; this covers
// a label a few words away, "born in Ohio 7 19 84").
func validBareDOBAt(val, ctx string, i int) bool {
	if !validBareDOB(val) {
		return false
	}
	parts, seps := dobParts(val)
	if len(parts) != 3 {
		// Compact YYYYMMDD: only the dated-model brake applies
		// (claude-sonnet-4-20250514 passes, dob-19840719 masks).
		return !isModelDateTokenAt(ctx, val, i)
	}
	p0 := atoiSafe(parts[0])
	dotted := strings.Contains(val, ".")
	underscore := strings.Contains(val, "_")
	spaced := strings.Contains(val, " ")
	// Year position decides which brakes apply: a YMD
	// candidate's last part is the day, not a two-digit year
	// (1984_7_19, 1984-07_19), so the two-digit-year brakes
	// below must not swallow it.
	ymd := len(parts[0]) == 4
	yearLast4 := !ymd && len(parts[2]) == 4
	twoDigitYear := !ymd && len(parts[2]) == 2
	yyFirst := twoDigitYear && len(parts[0]) == 2 && p0 > 12
	// Unambiguous four-digit-year date: YMD in any digit
	// widths (1984_7_9), or DMY/MDY with a two-digit month or
	// day part (19_7_1984, 7.19.1984, 07_1_2025). Both-single
	// year-last forms (4_1_2025, 4.1.2025) stay version-shaped.
	unambiguous := ymd || (yearLast4 && (len(parts[0]) == 2 || len(parts[1]) == 2))
	before := contextWordsBefore(ctx, i, 6)
	labeled := false
	for _, w := range before {
		if dobLabelWords[w] {
			labeled = true
		}
	}
	hasLabel := func(set map[string]bool) bool {
		for _, w := range before {
			if set[w] {
				return true
			}
		}
		return false
	}
	j := i + len(val)
	// Two-digit-year dates (7-19-84, 7.19.84, 84-07-19, 7_19_84,
	// 7 19 84) are DOBs, but version/model shapes are not:
	// ernie-4.5-21b and llama-3.3-70b carry mixed separators and a
	// glued unit letter. Bare form requires consistent separators
	// and no glued alphanumeric on either side; the labeled DOB
	// rule still catches mixed forms with a label.
	if twoDigitYear {
		if len(seps) == 2 && seps[0] != seps[1] {
			return false
		}
		if i > 0 && isAlnumByte(ctx[i-1]) {
			return false
		}
		if j < len(ctx) && isAlnumByte(ctx[j]) {
			return false
		}
	}
	// Dotted/underscore version shapes are not DOBs: release
	// 01.02.03.04 (date window inside a longer dotted chain),
	// 1_7_19_84 (identifier window), v4_1_2025 / 4.1.2025
	// (both-single year-last version), and any dotted or
	// underscore form under a version label (version
	// 1984.7.19, version_19_7_1984, build_1984-07_19). An
	// unambiguous four-digit-year date is not a chain window
	// even after a dotted/underscore version prefix
	// (gpt-4.1.1984.7.19, gpt-4.1_19_7_1984,
	// gpt-4.1.19.7.1984): the dated-model brake below exempts
	// it only for a recent model year, so an old suffix still
	// masks in text and blocks in a model field.
	if dotted || underscore {
		if !unambiguous && i >= 2 && ctx[i-2] >= '0' && ctx[i-2] <= '9' &&
			((dotted && ctx[i-1] == '.') || (underscore && ctx[i-1] == '_')) {
			return false
		}
		if dotted && !unambiguous &&
			j+1 < len(ctx) && ctx[j] == '.' && ctx[j+1] >= '0' && ctx[j+1] <= '9' {
			return false
		}
		if !labeled && hasLabel(dobVersionLabels) {
			return false
		}
		// Both-single year-last forms are versions
		// (v4_1_2025, 4.1.2025, 4_1-2025); one two-digit
		// part makes it a date (19_7_1984, 7.19.1984).
		// The labeled rule catches both-single forms with
		// a DOB label.
		if !labeled && yearLast4 && len(parts[0]) < 2 && len(parts[1]) < 2 {
			return false
		}
		// No two-digit month/day at all with a 2-digit
		// underscore year (1_2_03) is an identifier.
		if underscore && !labeled && twoDigitYear &&
			len(parts[0]) < 2 && len(parts[1]) < 2 {
			return false
		}
		// Dotted YY-MM-DD with a single-digit month
		// (84.7.19, last part a plausible day) stays a
		// version shape; DMY 19.7.84 (last part not a
		// plausible day) still masks.
		if dotted && yyFirst && len(parts[1]) < 2 && atoiSafe(parts[2]) <= 31 {
			return false
		}
	}
	if spaced && !labeled {
		// A spaced run inside a longer spaced number list, a
		// quantity with a unit, a money/percent amount, or a
		// document/inventory reference is not a bare DOB
		// (order 7 19 84 items, page 7 19 84, $7 19 84).
		if i >= 2 && ctx[i-1] == ' ' && ctx[i-2] >= '0' && ctx[i-2] <= '9' {
			return false
		}
		if j+1 < len(ctx) && ctx[j] == ' ' && ctx[j+1] >= '0' && ctx[j+1] <= '9' {
			return false
		}
		if i > 0 && ctx[i-1] == '$' {
			return false
		}
		if j < len(ctx) && ctx[j] == '%' {
			return false
		}
		if hasLabel(dobAmbiguousLabels) {
			return false
		}
		if dobUnitWords[contextWordAfter(ctx, j)] {
			return false
		}
		// No two-digit month/day at all (1 2 03, 4 1 2025)
		// is a number list / version, not a date; 7 19 84,
		// 19 7 1984, and YMD 1984 7 19 still mask.
		if !ymd && len(parts[0]) < 2 && len(parts[1]) < 2 {
			return false
		}
	}
	if yyFirst && !spaced && !underscore && !labeled &&
		hasLabel(dobAmbiguousLabels) {
		return false // build 84-07-19, section 84-07-19, id 84-07-19
	}
	// Datetime timestamps are not DOBs.
	if j+1 < len(ctx) && (ctx[j] == 'T' || ctx[j] == 't') &&
		ctx[j+1] >= '0' && ctx[j+1] <= '9' {
		return false
	}
	// Dated model IDs are not DOBs: gpt-4.1-2025-04-14 (the DOB
	// window 4.1-2025 overlaps the date suffix), o3-2025-04-16,
	// claude-sonnet-4-20250514. A name slug prefix
	// (claude-jane-public-20250514) or a bare label prefix
	// (dob-1984-07-19) keeps the DOB finding, and an old date
	// suffix (gpt-4.1-1984-07-19) is never exempt: the overlap
	// retry finds 1984-07-19 inside the rejected 4.1-19 window
	// and the model-date year floor refuses the exemption.
	if isModelDateTokenAt(ctx, val, i) {
		return false
	}
	return true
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
select insert update delete desc asc limit offset having union distinct exists between
primary foreign references constraint trigger procedure declare cursor fetch returning
conflict excluded coalesce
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
	if isPlacePair(parts[0], parts[len(parts)-1]) {
		return false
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
	// (Public, Jane) with the stoplist brake; place pairs (Paris,
	// France / London, England / Austin, Texas) are geography, not a
	// reversed person.
	if isPlacePair(first, last) {
		return false
	}
	if stateNames[normalizeNameWord(last)] || stateNames[normalizeNameWord(first)] {
		return false
	}
	if lexiconPair(first, last) {
		return true
	}
	if validLowercaseRareName(first + " " + last) {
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

// validReversedPunctName validates Public; Jane / Public: Jane /
// Public/Jane / Public (Jane). Punctuation headings ("Result: Reply",
// "Paris: France") must not mask, so a lexicon pair, a surname/given
// anchor with a non-dictionary partner, or a rare-name signal is
// required; the generic Titlecase brake alone is not enough here.
func validReversedPunctName(val string) bool {
	parts := strings.FieldsFunc(val, func(r rune) bool {
		return r == ';' || r == ':' || r == '/' || r == '(' || r == ')' ||
			r == ' ' || r == '\t'
	})
	if len(parts) != 2 {
		return false
	}
	last, first := parts[0], parts[1]
	if normalizeNameWord(first) == normalizeNameWord(last) {
		return false // repeated vendor/model token: Qwen/Qwen
	}
	if isPlacePair(first, last) {
		return false
	}
	if lexiconPair(first, last) {
		return true
	}
	fl, ll := normalizeNameWord(first), normalizeNameWord(last)
	if functionWords[fl] || functionWords[ll] || techStop[fl] || techStop[ll] {
		return false
	}
	if validLowercaseRareName(fl + " " + ll) {
		return true
	}
	// Surname anchor in surname position with a name-like given token,
	// or given anchor with a non-dictionary surname token.
	if isSurname(ll) && strongGivenEvidence(fl) && !commonProseWords[fl] {
		return true
	}
	if isGiven(fl) && !commonProseWords[ll] &&
		(hasNameSignal(ll) || !inDictionary(ll)) {
		return true
	}
	return false
}

// placeNames: cities, countries, and regions whose PAIR is geography,
// not a person (Paris, France). A single place word paired with a
// surname/given name (Paris Hilton, Sydney Smith) still masks; only
// the both-place pair brakes.
var placeNames = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
paris france london england berlin germany madrid spain rome italy
tokyo japan sydney australia toronto canada vancouver montreal ottawa
beijing china shanghai delhi india mumbai seoul korea taipei taiwan
bangkok thailand hanoi vietnam jakarta indonesia manila philippines
singapore hong kong kuala lumpur dubai emirates doha qatar riyadh
cairo egypt lagos nigeria nairobi kenya johannesburg africa cape town
moscow russia kyiv ukraine warsaw poland prague czech vienna austria
zurich switzerland geneva amsterdam netherlands brussels belgium
stockholm sweden oslo norway copenhagen denmark helsinki finland
reykjavik iceland dublin ireland edinburgh scotland cardiff wales
lisbon portugal athens greece istanbul turkey ankara jerusalem israel
tehran iran baghdad iraq kabul afghanistan karachi pakistan dhaka
bangladesh colombo sri lanka kathmandu nepal yangon myanmar
mexico brazil argentina chile peru colombia venezuela ecuador bolivia
paraguay uruguay guatemala honduras nicaragua panama cuba jamaica haiti
bahamas barbados trinidad guyana suriname belize
austin texas dallas houston phoenix arizona denver colorado seattle
washington portland oregon chicago illinois boston massachusetts
atlanta georgia miami florida orlando tampa nashville tennessee
memphis charlotte raleigh durham richmond virginia baltimore maryland
philadelphia pennsylvania pittsburgh cleveland ohio cincinnati
columbus detroit michigan minneapolis minnesota milwaukee wisconsin
kansas missouri louisville kentucky indianapolis indiana nashville
las vegas nevada reno salt lake utah boise idaho helena montana
cheyenne wyoming fargo dakota sioux falls omaha nebraska des moines
iowa little rock arkansas jackson mississippi birmingham alabama
new orleans louisiana oklahoma tulsa wichita albuquerque mexico
tucson mesa fresno sacramento oakland bakersfield riverside stockton
lexington henderson greensboro plano lincoln jersey city anchorage
alaska honolulu hawaii
america europe asia oceania britain kingdom scandinavia iberia
bavaria catalonia andalusia tuscany sicily sardinia corsica crete
cyprus malta gibraltar monaco luxembourg liechtenstein andorra
`) {
		m[w] = true
	}
	return m
}()

func isPlacePair(a, b string) bool {
	na, nb := normalizeNameWord(a), normalizeNameWord(b)
	if placeNames[na] && (placeNames[nb] || stateNames[nb]) {
		return true
	}
	if placeNames[nb] && stateNames[na] {
		return true
	}
	return stateNames[na] && stateNames[nb]
}

// validDigitSpacedSSN validates a digit-by-digit separated SSN and rejects
// matches that are a 9-digit window inside a longer separated digit run
// (e.g. the first 9 of "4 1 2 3 4 5 6 7 8 9").
func validDigitSpacedSSN(val, ctx string) bool {
	if !ValidSSN(val) {
		return false
	}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	isSep := func(c byte) bool { return c == ' ' || c == '.' || c == '-' }
	found := false
	for offset := 0; offset < len(ctx); {
		i := strings.Index(ctx[offset:], val)
		if i < 0 {
			return !found
		}
		found = true
		i += offset
		beforeOK := !(i >= 2 && isSep(ctx[i-1]) && isDigit(ctx[i-2]))
		j := i + len(val)
		afterOK := !(j+1 < len(ctx) && isSep(ctx[j]) && isDigit(ctx[j+1]))
		if beforeOK && afterOK {
			return true
		}
		offset = i + 1
	}
	return false
}

// commonProseWords extends nonNameWords for the lowercase rare-name rule:
// ordinary English that must not mask as a person (colors, animals, nature,
// food, body, home, tech, common verbs/adjectives/adverbs/abstract nouns).
var commonProseWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
red orange yellow green blue purple pink brown black white gray grey gold silver violet indigo turquoise magenta beige maroon navy teal olive coral salmon khaki lavender ivory crimson scarlet amber emerald ruby sapphire
dog cat bird fish horse cow pig sheep goat chicken duck mouse rabbit bear wolf fox deer lion tiger elephant monkey snake frog turtle whale shark eagle owl penguin butterfly bee ant spider dragon unicorn banana apple grape lemon melon peach pear plum cherry berry mango kiwi bread cheese butter milk coffee tea sugar salt pepper rice pasta pizza salad soup cake cookie chocolate vanilla honey
sun moon star sky cloud rain snow wind storm thunder lightning river lake ocean sea beach mountain forest tree flower grass leaf stone rock fire water earth air light dark night morning evening summer winter spring autumn fall season weather
head face eye ear nose mouth hand foot arm leg heart brain body blood bone skin hair tooth tongue neck shoulder knee finger
house home door window wall roof floor kitchen bathroom bedroom garden garage street bridge park store shop market school office hospital church library museum theater movie music book story letter word language question answer problem idea thing way day year time people man woman child friend family mother father sister brother baby
computer phone screen keyboard mouse server client network software hardware database program code file data system user account password email website internet browser window button menu page link image video audio text message chat call meeting work job business money price cost market sales customer product service company team project report plan design test error bug feature update version release
good bad big small large little new old young long short high low fast slow hot cold warm cool happy sad easy hard simple strong weak right wrong true false same different important possible available free full open close ready early late young able sure clear special certain personal local national public private general common complete single current previous next last first second third final major minor central main primary
make take get go come see know think feel want need like love hate hope wish try ask tell talk speak call help show play move live work write read learn change watch follow stop create speak allow add spend grow open walk win teach offer remember consider appear buy wait serve die send build stay fall cut reach kill remain suggest raise pass sell require report decide pull return explain hope develop carry break receive agree support hit produce eat cover catch draw choose cause point listen realize place close involve seek throw fill represent reduce agree pick wear argue settle wish fly avoid jump throw smile laugh cry sleep wake dream drive ride swim sing dance cook clean wash paint draw count measure check test fix repair build design plan manage lead follow teach learn study practice
quickly slowly carefully easily really very just also only even still already always never often sometimes usually probably maybe perhaps actually basically literally seriously honestly finally recently currently previously initially eventually suddenly immediately gradually
about above across after against along among around before behind below beneath beside between beyond during inside into like near off onto out over past through under until upon within without according because although however therefore meanwhile otherwise instead besides moreover furthermore nevertheless
thing things stuff way ways kind sort type part place case point fact hand side head house service water room story money example business issue book place right system program question night point home work play area story fact month lot right study book eye job word business issue side kind head house service friend father power hour game line end member law car city community name team minute idea body information back parent face others level office door health person art war history party result change morning reason research girl boy moment air teacher force education
with plus cannot someone else every each duplicate explicit remote confidential boundary enclave loopback avoids gzip decode sanitize sanitizes tokenizes shell entropy heuristics proxy leaks drifts pennies rejects scans object category shadow offsets blocks buffers prefixes paths include tolerant fallback become synthetic prevent double schema validators dollar ledgers bodies counts query launchctl bootstrap stale exports contributor mode provider ignore layer firewall allows outbound credential credentials assignments requests leave wrap tool calls strings format model rewrite egress gate binary entropy strings remote cannot explicit plus
quantum banana elephant purple monkey tiger dragon wizard castle garden market river mountain valley island desert jungle forest meadow harbor lighthouse beacon compass anchor sailor pirate treasure crystal diamond emerald sapphire ruby pearl marble granite copper bronze iron steel wooden golden silver crystal velvet silk cotton leather plastic glass paper metal stone
api json xml sql css html http https tcp udp dns tls ssh ftp smtp regex yaml toml csv pdf png jpg gif svg mp4 wav zip tar gzip sdk url uri vm retries jitter flexbox layout join condition response payload measured exceeded recorded height increased oak dam
config server client database network cache queue worker thread process memory disk storage backup restore deploy build release version branch commit merge review ticket task issue comment message channel thread inbox folder archive search filter sort export import upload download sync async sync
happy birthday congratulations welcome thanks please sorry hello goodbye morning afternoon evening night today tomorrow yesterday weekend holiday vacation travel flight hotel airport train station ticket passport luggage camera photo picture video music song movie book story game sport soccer baseball football tennis golf swimming running cycling hiking camping fishing hunting
`) {
		m[w] = true
	}
	return m
}()

var surnameSuffixes = []string{
	"worth", "son", "sen", "berg", "stein", "ford", "wood", "field", "ton",
	"ley", "ham", "shire", "cott", "hurst", "combe", "thorpe", "ski", "ova",
	"ez", "ian", "opoulos", "akis", "enko", "chuk", "ville", "land", "more",
	"shaw", "gate", "ridge", "brook", "stone", "well", "by", "man", "mann",
	"bach", "hardt", "meyer", "schmidt", "fischer", "weber", "hoffman",
}

var proseSuffixes = []string{
	"ing", "ed", "ly", "tion", "sion", "ness", "ment", "able", "ible",
	"ous", "ive", "ful", "less", "ism", "ist", "ity", "ance", "ence",
	"ship", "hood", "dom", "age", "ure", "sis", "ium", "eous", "ious",
}

func hasNameSignal(w string) bool {
	for _, suf := range surnameSuffixes {
		if strings.HasSuffix(w, suf) {
			return true
		}
	}
	if strings.ContainsAny(w, "qxz") {
		return true
	}
	for _, suf := range []string{"ee", "ie", "ette", "elle", "anna", "ina", "ita", "ella", "illa"} {
		if strings.HasSuffix(w, suf) {
			return true
		}
	}
	return false
}

// validLowercaseRareName: lowercase pair where neither word is common prose
// and at least one word carries a name signal. Lexicon words count as signal
// so "jane quuxworth" masks, but a common-prose partner still brakes it
// ("jane called" does not mask).
func validLowercaseRareName(val string) bool {
	first, rest, ok := strings.Cut(val, " ")
	if !ok {
		first, rest, ok = strings.Cut(val, "\t")
		if !ok {
			return false
		}
	}
	rest = strings.TrimSpace(rest)
	if strings.ContainsAny(rest, " \t") {
		return false
	}
	words := []string{normalizeNameWord(first), normalizeNameWord(rest)}
	signal := true
	for _, w := range words {
		if len(w) < 4 || len(w) > 20 {
			return false
		}
		if nonNameWords[w] || commonProseWords[w] || numberWords[w] {
			return false
		}
		lexicon := givenNames[w] || surnames[w]
		if !lexicon {
			for _, suf := range proseSuffixes {
				if strings.HasSuffix(w, suf) {
					return false
				}
			}
		}
		if !lexicon && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "opoulos") && !strings.HasSuffix(w, "akis") {
			return false
		}
		if !lexicon && !hasNameSignal(w) {
			signal = false
		}
	}
	return signal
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
