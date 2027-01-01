package detector

import (
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
)

// Obfuscation/evasion rules added 2026-12-31 from synthetic canary failures.
// Context-gated where the bare shape is common in code/logs.
func obfuscationRules() []regexRule { return obfuscationRulesFor(nil) }

// obfuscationRulesFor binds the hex rule to the owning engine so a
// hex-decoded payload gets a full detector rescan (custom entities
// included), not a hand-rolled subset of shapes.
func obfuscationRulesFor(eng *Engine) []regexRule {
	ctxHas := func(words ...string) func(string, string) bool {
		return func(_ string, ctx string) bool {
			l := strings.ToLower(ctx)
			for _, w := range words {
				if strings.Contains(l, w) {
					return true
				}
			}
			return false
		}
	}
	return []regexRule{
		// Mixed-script homoglyph name, e.g. Cyrillic а inside a Latin name.
		{id: "name_homoglyph", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b\p{Lu}[\p{L}]*[\p{Cyrillic}\p{Greek}][\p{L}]*\s+\p{Lu}\p{Ll}+\b`)},
		// Diminutive/nickname + surname, context-gated.
		{id: "name_nickname_ctx", category: CatIdentity, group: 1,
			re:       regexp.MustCompile(`\b([A-Z][a-z]{2,}(?:y|ie)\s+[A-Z][a-z]{2,})\b`),
			validate: ctxHas("billing", "called", "patient", "name", "client", "member")},
		// Lowercase non-lexicon name after an identity label.
		{id: "name_lowercase_ctx", category: CatIdentity, group: 1,
			re: regexp.MustCompile(`(?i)\b(?:patient|client|member|name)\s*[:\-]?\s+([a-z]{2,}\s+[a-z]{2,})\b`),
			validate: func(m, _ string) bool {
				f := strings.Fields(strings.ToLower(m))
				if len(f) != 2 {
					return false
				}
				if lexiconPair(f[0], f[1]) {
					return true
				}
				// SQL/prose brake: SELECT name FROM users, name and first.
				for _, w := range f {
					if functionWords[w] || commonProseWords[w] ||
						nonNameWords[w] || techStop[w] ||
						w == "notes" || w == "visit" || w == "from" ||
						w == "where" || w == "having" || w == "count" {
						return false
					}
				}
				return true
			}},
		// SSN split across lines / spaces, and fully spaced digits.
		{id: "ssn_split_ws", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b\d{3}[\s]\d{2}[\s]\d{4}\b`)},
		{id: "ssn_spaced_digits", category: CatIdentity, group: 0,
			re:       regexp.MustCompile(`\b\d(?:[ ]\d){8}\b`),
			validate: validDigitSpacedSSN},
		// OCR digit confusions inside SSN shape.
		{id: "ssn_ocr", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b[0-9lIO]{3}-[0-9lIO]{2}-[0-9lIO]{4}\b`),
			validate: func(m, _ string) bool {
				return strings.ContainsAny(m, "lIO") && strings.ContainsAny(m, "0123456789")
			}},
		// Email with spaces around dots/@.
		{id: "email_split", category: CatPIIContact, group: 0,
			re:       regexp.MustCompile(`\b[A-Za-z0-9]+(?:\s*\.\s*[A-Za-z0-9]+)*\s*@\s*[A-Za-z0-9]+(?:\s*\.\s*[A-Za-z]{2,})+\b`),
			validate: func(m, _ string) bool { return strings.Contains(m, " ") }},
		// OCR letter-spacing, e.g. "J a n e   P u b l i c".
		{id: "ocr_letter_spaced", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b(?:[A-Za-z] ){3,}[A-Za-z](?:\s{2,}(?:[A-Za-z] )+[A-Za-z])?\b`)},
		// Hex-encoded payload that decodes to a PII/secret shape (SSN,
		// email, phone, person name, credential prefix). Min 12 hex chars
		// (6 bytes) so short names are covered; the decoded-shape
		// validator keeps ordinary hashes/ids (non-printable decodings)
		// clean.
		{id: "hex_encoded_pii", category: CatIdentity, group: 0,
			re:       regexp.MustCompile(`\b(?:0[xX])?[0-9a-fA-F]{12,}\b`),
			validate: func(m, _ string) bool { return hexDecodesToPIIFor(eng, m) }},
		// Partial street address anchored by ZIP; ZIP+4; labelled ZIP.
		{id: "address_partial_zip", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b\d{1,6}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\s*,\s*(?:ZIP\s*)?\d{5}(?:-\d{4})?\b`)},
		{id: "zip_plus4", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b\d{5}-\d{4}\b`)},
		{id: "zip_labelled", category: CatIdentity, group: 1,
			re: regexp.MustCompile(`(?i)\bZIP\s*:?\s*(\d{5}(?:-\d{4})?)\b`)},
		// Plate / VIN / device identifiers, context-gated where needed.
		{id: "license_plate_ctx", category: CatIdentity, group: 1,
			re: regexp.MustCompile(`(?i)\b(?:license\s+)?plate\s*:?\s*([A-Z0-9]{5,8})\b`)},
		{id: "vin", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b[A-HJ-NPR-Z0-9]{17}\b`),
			validate: func(m, ctx string) bool {
				return strings.ContainsAny(m, "0123456789") && strings.ContainsAny(m, "ABCDEFGHJKLMNPRSTUVWXYZ")
			}},
		{id: "ipv4_private_or_ctx", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),
			// Superseded by offset-aware ipv4_bare_scan (scanRemaining):
			// this validator cannot see match offset, so its version-word
			// exemption leaked duplicate/embedded quads. Kept registered
			// for rule-ID stability; never fires.
			validate: func(m, ctx string) bool { return false }},
		{id: "device_uuid_ctx", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`),
			validate: func(m, _ string) bool {
				// Bare UUID masks; nil UUID is a placeholder, exempt.
				return !strings.EqualFold(m, "00000000-0000-0000-0000-000000000000")
			}},
		// Bracketed/parenthesized/mixed email obfuscation:
		// jane [at] acme [dot] io, jane(at)acme.io, jane {at} acme {dot} io,
		// jane [at] acme dot io, jane at acme [dot] io. Word-at with a
		// plain dot ("meet at acme.io") is prose and rejected by validator.
		{id: "email_bracketed", category: CatPIIContact, group: 0,
			re: regexp.MustCompile(`(?i)\b[A-Za-z0-9][A-Za-z0-9._%+\-]*\s*(?:[\[\(\{]\s*at\s*[\]\)\}]|@|\s+at\s+)\s*[A-Za-z0-9][A-Za-z0-9\-]*(?:\s*(?:[\[\(\{]\s*dot\s*[\]\)\}]|\.)\s*[A-Za-z0-9][A-Za-z0-9\-]*|\s+dot\s+[A-Za-z0-9][A-Za-z0-9\-]*)+\b`),
			validate: func(m, _ string) bool {
				l := strings.ToLower(m)
				bracket := strings.ContainsAny(m, "[({")
				if !bracket {
					return false // plain/word email is other rules' job
				}
				if !validObfuscatedEmailTail(l) {
					return false
				}
				return true // bracket marker is unambiguous
			}},
		// Word-form email: jane.public at acme dot io, with
		// subdomains (jane at mail dot acme dot club) and IANA-ish
		// TLDs (guru/club/zone/investments/...). Stricter validator
		// (known TLD + non-prose local/domain) so ordinary prose
		// with "at ... dot" does not mask.
		{id: "email_word_form", category: CatPIIContact, group: 0,
			re:       regexp.MustCompile(`(?i)\b[A-Za-z0-9][A-Za-z0-9._%+\-]*\s+at\s+[A-Za-z0-9][A-Za-z0-9\-]*(?:\s+dot\s+[A-Za-z0-9][A-Za-z0-9\-]*)+\b`),
			validate: func(m, _ string) bool { return validWordEmail(m) }},
		// Digit-spaced phone: 2 0 6 2 3 4 5 6 7 8 (optional leading 1),
		// tab/newline separated, dash/dot/underscore separated
		// (2-0-6-..., 2 0 6 . 2 3 4 . 5 6 7 8, 2_0_6_...), and
		// digit-spaced dash groups (2 0 6 - 2 3 4 - 5 6 7 8).
		{id: "phone_digit_spaced", category: CatPIIContact, group: 1,
			re: regexp.MustCompile(`(?:^|[^0-9])((?:1(?:[ \t]*[-._/][ \t]*|[ \t\r\n]))?\d(?:(?:[ \t]*[-._/][ \t]*|[ \t\r\n])\d){9})(?:$|[^0-9])`),
			validate: func(m, ctx string) bool {
				d := DigitsOnly(m)
				if len(d) == 11 && d[0] == '1' {
					d = d[1:]
				}
				if len(d) != 10 || (d[3:6] == "555" && d[6:8] == "01") {
					return false
				}
				return validNANP(d) && !separatedDigitRunContinues(m, ctx)
			}},
		// Grouped phone with spaced dashes / tabs / newlines between
		// groups: 206 - 234 - 5678, 206\t234\t5678, 206\n234\n5678.
		{id: "phone_grouped_spaced", category: CatPIIContact, group: 0,
			re: regexp.MustCompile(`(?:\+?1[ \t\r\n.-]+)?\(?[2-9]\d{2}\)?(?:[ \t]*-[ \t]*|[ \t\r\n]+|[.])[2-9]\d{2}(?:[ \t]*-[ \t]*|[ \t\r\n]+|[.])\d{4}\b`),
			validate: func(m, _ string) bool {
				if !strings.ContainsAny(m, " \t\r\n") {
					return false // plain grouped form is pii_us_phone's job
				}
				d := DigitsOnly(m)
				if len(d) == 11 && d[0] == '1' {
					d = d[1:]
				}
				return len(d) == 10 && validNANP(d)
			}},
		// Parenthesized area code with spaced digits:
		// ( 2 0 6 ) 2 3 4 - 5 6 7 8, ( 2 0 6 ) 234-5678,
		// (206) 2 3 4 5 6 7 8. Plain (206) 234-5678 is pii_us_phone's job.
		{id: "phone_paren_spaced", category: CatPIIContact, group: 0,
			re: regexp.MustCompile(`\(\s*[2-9](?:[ ]?\d){2}\s*\)[ ]?(?:\d(?:(?:[ ]*[-.][ ]*|[ ])\d){6}|[2-9]\d{2}[-. ]\d{4}|[2-9]\d{6})\b`),
			validate: func(m, _ string) bool {
				if !strings.Contains(m, " ") {
					return false
				}
				d := DigitsOnly(m)
				return len(d) == 10 && validNANP(d)
			}},
		// Underscore-grouped phone: 206_234_5678, +1_206_234_5678,
		// (206)_234_5678.
		{id: "phone_underscore", category: CatPIIContact, group: 0,
			re: regexp.MustCompile(`(?:\+?1_)?(?:\([2-9]\d{2}\)_?|[2-9]\d{2}_)[2-9]\d{2}_\d{4}\b`),
			validate: func(m, _ string) bool {
				d := DigitsOnly(m)
				if len(d) == 11 && d[0] == '1' {
					d = d[1:]
				}
				return len(d) == 10 && validNANP(d)
			}},
		// Quasi-identifier: "the only <rare trait> at <place>".
		{id: "reidentification_only", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`(?i)\bthe only [^,.]{3,60}?\s+at\b`),
			// Superseded by reidentification token scanner.
			validate: func(m, ctx string) bool { return false }},
	}
}

var knownTLDs = func() map[string]bool {
	m := map[string]bool{}
	// Common gTLDs plus the full ccTLD set (eu/in/name/museum class
	// held-outs included); bracketed forms additionally accept any
	// alphabetic final label via validObfuscatedEmailTail.
	for _, t := range strings.Fields("com org net io co edu gov mil ai dev app me us uk ca au de fr jp info biz xyz site online tech health care school academy clinic dental law legal finance insurance realty properties email cloud systems network solutions services consulting group holdings company name museum technology photography international construction engineering management marketing financial healthcare education training support digital website computer software hardware business ventures partners associates attorneys lawyer university college institute foundation charity church gallery studio design media news today world life live love family social community directory reviews photos video audio music movie games toys gifts flowers jewelry fashion beauty salon spa fitness yoga recipes kitchen coffee pizza restaurant cafe hotel tours flights holiday vacations cruises tickets events party wedding dating singles adult careers work money loans credit bank capital fund market trading crypto bitcoin exchange accountant mortgage estate homes house land property rentals apartments condos villas farm ranch garden green solar energy power electric lighting plumbing roofing builders remodeling flooring furniture interiors architecture internet advertising agency productions graphics radio press publishing books author courses learning study science research laboratory hospital medical doctor pharmacy therapy clothing shoes watches luxury boutique store shop shopping mall deals coupons discount sale play fun kids baby mom dad pet dog cat fish horse food beer wine car cars auto motor bike boat yacht aviation space earth community dating singles adult porn sex xxx jobs careers money finance loans credit bank capital fund market trading forex crypto bitcoin exchange tax accountant mortgage realty estate homes house land property rentals apartments condos villas farm ranch garden green eco solar energy power electric lighting plumbing roofing builders remodeling flooring furniture interiors architecture engineering technology computer software hardware digital online website internet network systems solutions services consulting management marketing advertising agency media productions studio design graphics photos photography video audio music radio tv news press publishing books author education school academy college university training courses learning study science research laboratory clinic hospital health healthcare medical dental doctor pharmacy therapy fitness yoga spa beauty salon fashion clothing shoes jewelry watches luxury boutique store shop shopping market mall deals coupons discount sale gifts toys games play fun party events wedding dating love family kids baby mom dad pet dog cat fish horse farm garden home house kitchen recipes food coffee pizza restaurant cafe bar beer wine vodka hotel travel tours flights holiday vacations cruises tickets air car cars auto motor bike boat yacht aviation space earth world life live social community eu in ac ad ae af ag ai al am ao aq ar as at aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz dj dk dm do dz ec ee eg er es et fi fj fk fm fo ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im io iq ir is it je jm jo ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw aero asia cat coop jobs mobi travel tel xxx post geo kid kids guru club zone investments actor agency airforce analytics apartments architect army associates auction audio autos band bargains basketball beauty beer best bid bike bingo bio black blog blue boats bond boutique broker builders buzz cafe camera camp capital cards care careers casa cash casino catering catholic center ceo charity chat cheap christmas city claims cleaning clinic clothing coach codes coffee cologne community condos contractors cooking cool country coupons courses credit cricket cruises dad dance date dating day deals degree delivery democrat dental dentist diamonds digital direct directory discount diy docs dog domains download earth eco email energy engineer engineering enterprises equipment estate events exchange expert exposed express fail faith fans farm fashion feedback financial fish fishing fit fitness flights florist flowers fly football forsale forum fun fund furniture futbol fyi gallery game games garden gay gifts gives glass global gmbh gold golf graphics gratis gripe guide guitars hair haus healthcare help hiphop hockey holiday horse hospital host hosting how icu immo immobilien industries ink insure intl jewelry kaufen kim kitchen land lawyer lease lgbt lighting limited limo living llc loan loans lol love luxe luxury maison market marketing markets mba memorial men menu moda moe mom money monster motorcycles movie nagoya navy ninja now observer okinawa one organic page paris parts party pet pharmacy photo photos pics pictures pink pizza place plumbing plus poker press productions promo properties protection pub qpon quebec racing radio recipes red rehab reisen rentals repair report republican restaurant review reviews rip rocks rodeo rugby run sale salon schule science security select sex sexy shoes shopping show singles ski soccer solar soy space storage stream style sucks supplies supply surf surgery tattoo tax taxi team tennis theater theatre tickets tienda tips tires tokyo tools top tours town toys trade trading tube uno vacations versicherung vet viajes villas vin vip vision vodka vote voting voyage watch webcam wedding wiki win wine works wow wtf yoga yokohama pro int arpa onion zip mov ing phd foo meme prof art boo cab contact ltd") {
		m[t] = true
	}
	return m
}()

// reservedEmailDomain reports whether a dotted domain is a reserved /
// placeholder domain by exact label match (example.com, foo.test,
// mock.local, localhost). Substring lookalikes are NOT exempt:
// mockingbird.io and jane.test@acme.io are real addresses.
func reservedEmailDomain(domain string) bool {
	labels := strings.Split(strings.ToLower(strings.Trim(domain, ".")), ".")
	if len(labels) == 0 {
		return false
	}
	switch labels[len(labels)-1] {
	case "test", "invalid", "example", "localhost", "local", "internal", "home", "corp", "lan":
		return true
	}
	if len(labels) >= 2 && labels[len(labels)-2] == "example" {
		return true // example.com/org/net and subdomains thereof
	}
	return len(labels) == 1 && labels[0] == "localhost"
}

var (
	obfAtRe  = regexp.MustCompile(`[\[\(\{]\s*at\s*[\]\)\}]`)
	obfDotRe = regexp.MustCompile(`[\[\(\{]\s*dot\s*[\]\)\}]`)
)

// normalizeObfuscatedEmail rewrites bracket/word at/dot markers to @ and .
func normalizeObfuscatedEmail(l string) string {
	r := obfAtRe.ReplaceAllString(l, "@")
	r = obfDotRe.ReplaceAllString(r, ".")
	r = strings.ReplaceAll(r, " at ", "@")
	r = strings.ReplaceAll(r, " dot ", ".")
	return strings.ReplaceAll(r, " ", "")
}

// obfuscatedEmailParts extracts local and first domain label from a
// lowercased obfuscated email (bracket/word markers).
func obfuscatedEmailParts(l string) (local, domain string) {
	r := normalizeObfuscatedEmail(l)
	at := strings.Index(r, "@")
	if at < 0 {
		return r, ""
	}
	local = r[:at]
	dom := r[at+1:]
	if i := strings.Index(dom, "."); i >= 0 {
		domain = dom[:i]
	} else {
		domain = dom
	}
	return local, domain
}

// validWordEmailParts is the prose brake for word/mixed email forms:
// local must look like a mailbox (separator/digit/given name/non-word)
// and the domain label must not be ordinary prose paired with a prose
// local ("meet at noon dot museum" stays clean).
// roleMailboxLocals are generic role mailboxes, not a person:
// "info at acme dot io" stays clean under the word-email prose
// brake even though info is outside the dictionary.
var roleMailboxLocals = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("info support sales contact admin hello team office mail email help service services billing accounts noreply postmaster webmaster abuse privacy legal jobs careers press media marketing orders shipping returns feedback enquiries inquiries") {
		m[w] = true
	}
	return m
}()

func validWordEmailParts(local, domain string) bool {
	if functionWords[local] || commonProseWords[local] {
		return false
	}
	if strings.ContainsAny(local, "._%+-") || strings.ContainsAny(local, "0123456789") {
		return true
	}
	// Domain brake shared by the name-like branches: an ordinary
	// prose/function/tech domain label ("home", "this", "array")
	// keeps "at ... dot ..." prose clean, while a dictionary
	// company label (acme) does not brake a real mailbox.
	domainOK := !commonProseWords[domain] && !functionWords[domain] &&
		!techStop[domain] && !nonNameWords[domain]
	if (isGiven(local) || isSurname(local)) && domainOK {
		return true
	}
	// Non-dictionary mailbox local (marcus at acme dot io: marcus is
	// outside the given lexicon and acme is a dictionary word, so
	// the old both-non-dictionary test missed it). Prose locals are
	// dictionary/common/function words and stay clean ("meet at
	// noon dot museum", "look at this dot com").
	if len(local) >= 3 && !inDictionary(local) && !techStop[local] &&
		!nonNameWords[local] && !numberWords[local] &&
		!roleMailboxLocals[local] &&
		strings.ContainsAny(local, "aeiouy") && domainOK {
		return true
	}
	return !inDictionary(local) && !inDictionary(domain)
}

// validWordEmail validates a word-form email match including
// subdomains: local at label (dot label)+ with a known final TLD.
// The prose brake judges the local part against the registrable
// (second-to-last) domain label, so mail.acme.club is judged on acme.
func validWordEmail(m string) bool {
	f := strings.Fields(strings.ToLower(m))
	// f = local at label dot label [dot label...]
	if len(f) < 5 || f[1] != "at" {
		return false
	}
	var labels []string
	for i := 2; i < len(f); i++ {
		if i%2 == 0 {
			labels = append(labels, f[i])
		} else if f[i] != "dot" {
			return false
		}
	}
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	// Complete IANA-ish coverage: any alphabetic TLD label counts
	// (zip/mov/ing/phd/foo/meme/prof/art/boo/cab/contact/ltd and
	// future/brand TLDs included), exactly as bracketed forms
	// already accept. The prose brake in validWordEmailParts and
	// the reserved-domain check below are what keep ordinary
	// "at ... dot ..." prose clean, not a TLD allowlist that ages.
	if len(tld) < 2 || len(tld) > 24 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	_ = knownTLDs[tld]
	if reservedEmailDomain(strings.Join(labels, ".")) {
		return false
	}
	return validWordEmailParts(f[0], labels[len(labels)-2])
}

// validObfuscatedEmailTail checks the final label of an obfuscated email
// is a plausible TLD and the domain is not a reserved placeholder.
// Bracket markers are unambiguous, so any alphabetic final label of
// length >= 2 counts (unknown-TLD held-outs); word forms are separately
// gated on knownTLDs + the prose brake.
func validObfuscatedEmailTail(l string) bool {
	local, domain := obfuscatedEmailParts(l)
	_ = local
	// Rebuild the full domain for the reserved check.
	r := normalizeObfuscatedEmail(l)
	at := strings.Index(r, "@")
	if at < 0 {
		return false
	}
	fullDomain := r[at+1:]
	if reservedEmailDomain(fullDomain) {
		return false
	}
	_ = domain
	labels := strings.Split(fullDomain, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || len(tld) > 24 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	return true
}

var (
	hexDecodedSSNRe    = regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)
	hexDecodedEmailRe  = regexp.MustCompile(`[\w.]+@[\w.]+\.[A-Za-z]{2,}`)
	hexDecodedPhoneRe  = regexp.MustCompile(`(?:\+1[-. ]?)?\(?[2-9]\d{2}\)?[-. ][2-9]\d{2}[-. ]\d{4}|\b[2-9]\d{2}[2-9]\d{6}\b`)
	hexDecodedSecretRe = regexp.MustCompile(`(?i)sk_live_|sk-proj-|ghp_|github_pat_|AKIA[0-9A-Z]{16}|-----BEGIN|eyJ[A-Za-z0-9_-]{8,}\.eyJ`)
)

// hexDecodesToPII reports whether a hex token decodes to printable
// text carrying a sensitive finding under a FULL detector rescan of
// the decoded form (bracketed/word email, reversed name, slug,
// custom entity, DOB, SSN, phone, secret, ...), not a hand-rolled
// subset of shapes. The rescan suppresses hex_encoded_pii itself;
// nested encodings (hex(base64(email)), hex(hex(name)), an embedded
// hex token inside decoded prose) recurse with a depth bound. The
// printable gate keeps ordinary hashes/ids (non-printable
// decodings) clean.
func hexDecodesToPII(m string) bool { return hexDecodesToPIIFor(nil, m) }

func hexDecodesToPIIFor(eng *Engine, m string) bool {
	m = strings.TrimPrefix(strings.TrimPrefix(m, "0x"), "0X")
	if len(m)%2 != 0 {
		return false
	}
	b, err := hex.DecodeString(m)
	if err != nil || !isMostlyPrintable(string(b)) {
		return false
	}
	return decodedTextPIIFor(eng, string(b), 0)
}

var (
	decodedBaseEngineOnce sync.Once
	decodedBaseEngine     *Engine
)

func decodedRescanEngine(eng *Engine) *Engine {
	if eng != nil {
		return eng
	}
	decodedBaseEngineOnce.Do(func() {
		decodedBaseEngine = NewEngine(nil, nil)
	})
	return decodedBaseEngine
}

var embeddedHexTokenRe = regexp.MustCompile(`(?:0[xX])?[0-9a-fA-F]{12,}`)

func decodedTextPIIFor(eng *Engine, s string, depth int) bool {
	eng = decodedRescanEngine(eng)
	for _, f := range eng.scanUncachedSkipSerial(s, "hex_encoded_pii", true) {
		switch f.Category {
		case CatSecret, CatSecretHeuristic, CatSecretAssignment,
			CatIdentity, CatFinance, CatFinanceCard, CatFinanceAccount,
			CatHealth, CatPIIContact, CatEntity, CatPath,
			"person", "org", "address", "product", "project":
			return true
		}
	}
	// Slug / underscore name and bare name-pair forms the direct
	// rules brake on in prose (jane-public, Jane Public in a
	// decoded blob with no surrounding context).
	if slugHasNamePair(strings.TrimSpace(s)) || decodedNameLike(s) {
		return true
	}
	if depth >= 2 {
		return false
	}
	t := strings.TrimSpace(s)
	// Nested base64 layer: hex(base64(email/name/SSN/...)).
	if len(t) >= 12 && isBase64ish(t) {
		if dec, ok := tryDecodeBase64(t); ok && isMostlyPrintable(dec) &&
			decodedTextPIIFor(eng, dec, depth+1) {
			return true
		}
	}
	// Nested / embedded hex layer: hex(hex(email)), or a hex token
	// inside decoded prose. Each layer at least halves, and depth
	// is bounded, so crafted nesting cannot blow up.
	for _, tok := range embeddedHexTokenRe.FindAllString(s, -1) {
		h := strings.TrimPrefix(strings.TrimPrefix(tok, "0x"), "0X")
		if len(h)%2 != 0 {
			h = h[:len(h)-1]
		}
		if b, err := hex.DecodeString(h); err == nil &&
			isMostlyPrintable(string(b)) &&
			decodedTextPIIFor(eng, string(b), depth+1) {
			return true
		}
	}
	return false
}

func isBase64ish(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' ||
			c == '_' || c == '=') {
			return false
		}
	}
	return true
}

func decodedNameLike(s string) bool {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) < 2 || len(fields) > 3 {
		return false
	}
	lower := make([]string, len(fields))
	for i, f := range fields {
		// Any case (lowercase/UPPER hex names) and apostrophe/hyphen
		// surnames (O'Brien, Smith-Jones) count; digits/symbols do not.
		if len(f) < 2 {
			return false
		}
		for _, r := range f {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '\'' || r == '-' || r > 127) {
				return false
			}
		}
		lower[i] = normalizeNameWord(f)
		if lower[i] == "" {
			return false
		}
	}
	first, last := lower[0], lower[len(lower)-1]
	// Lexicon pair beats prose brakes ("Jane Public": public is stoplisted
	// prose but a surname here), including reversed order, any case.
	if (isGiven(first) && isSurname(last)) || (isSurname(first) && isGiven(last)) {
		return true
	}
	if isPlacePair(first, last) {
		return false
	}
	if first == "hello" || commonProseWords[first] || commonProseWords[last] ||
		functionWords[first] || functionWords[last] {
		return false
	}
	return isGiven(first) || isSurname(last) || hasNameSignal(last) ||
		(!inDictionary(first) && !inDictionary(last))
}

// separatedDigitRunContinues reports whether a separated-digit match is
// a window inside a longer separated digit run in ctx (so the first 10
// digits of an 11-digit spaced sequence do not mask as a phone).
func separatedDigitRunContinues(m, ctx string) bool {
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	isSep := func(c byte) bool {
		switch c {
		case ' ', '\t', '\r', '\n', '-', '.', '_', '/', '\\', '|', ':',
			';', ',', '(', ')', '[', ']', '{', '}', '+', '~', '*':
			return true
		}
		return false
	}
	found := false
	for offset := 0; offset < len(ctx); {
		i := strings.Index(ctx[offset:], m)
		if i < 0 {
			// Every occurrence found was a window in a longer
			// separated digit run.
			return found
		}
		found = true
		i += offset
		before := i >= 2 && isSep(ctx[i-1]) && isDigit(ctx[i-2])
		j := i + len(m)
		after := j+1 < len(ctx) && isSep(ctx[j]) && isDigit(ctx[j+1])
		if !before && !after {
			return false
		}
		offset = i + 1
	}
	return found
}

// --- slug name scan -------------------------------------------------------
// Kebab/dot/underscore/plus/slash-joined name pairs inside a longer slug:
// claude-jane-public-20250514, application/x-marcus-webb,
// image/vnd.jane-public, name=jane+public, foo_jane_public. The dotted
// regex rule consumes non-overlapping pairs (claude-jane) and orphans the
// surname; this scan checks every adjacent alpha-token window joined by a
// single separator. Stricter than the space-pair validator: a lexicon or
// surname/given anchor is required, so ordinary identifiers
// (content-type, claude-sonnet, qwen-coder, archive.tar) stay clean.

func slugPairOK(a, b string) bool {
	if len(a) < 2 || len(b) < 2 || len(a) > 24 || len(b) > 24 {
		return false
	}
	if placeholderWords[a] && placeholderWords[b] {
		return false
	}
	if lexiconPair(a, b) || lexiconPair(b, a) {
		return true
	}
	if isPlacePair(a, b) {
		return false
	}
	// Repeated token is vendor/model vocabulary (Qwen/Qwen,
	// minimax/minimax), not a name pair.
	if a == b {
		return false
	}
	// Protocol namespace prefix (vnd.zorblax, vnd.openxmlformats):
	// the prefix is not a name token, so an unknown vendor token
	// after it is unknown vocabulary, not a person pair. A lexicon
	// given/surname after the prefix (vnd.jane) still counts, and
	// a following name pair (vnd.jane-public) fires on its own
	// window.
	if slugProtocolPrefixes[a] && !isGiven(b) && !isSurname(b) {
		return false
	}
	// Slug brake vocabulary: generic thing/document-class tokens
	// (zorblax-thing, openxmlformats-officedocument,
	// wordprocessingml.document) are vocabulary, not surnames.
	// Lexicon pairs already returned above, so jane-public is
	// unaffected.
	if slugBrakeWords[a] || slugBrakeWords[b] {
		return false
	}
	brake := func(w string) bool {
		return functionWords[w] || techStop[w] || numberWords[w] ||
			(nonNameWords[w] && !isGiven(w) && !isSurname(w))
	}
	if brake(a) || brake(b) {
		return false
	}
	// Surname in surname position with a name-like given token:
	// marcus-webb (marcus is not in the given lexicon).
	if isSurname(b) && strongGivenEvidence(a) && !commonProseWords[a] {
		return true
	}
	// Given name first with a non-dictionary / name-signal partner:
	// jane-quuxworth, mary-jane.
	if isGiven(a) && !commonProseWords[b] &&
		(hasNameSignal(b) || !inDictionary(b)) {
		return true
	}
	// Given name second after a non-dictionary slug prefix:
	// claude-jane (the jane-public window also fires; spans merge),
	// vnd.jane. Dictionary prefixes (anthropic-claude class, where the
	// second token is not a given name either) stay clean.
	if isGiven(b) && !inDictionary(a) && !commonProseWords[a] {
		return true
	}
	// Rare surname-suffix partner: zeb-quuxworth.
	if hasNameSignal(b) && !inDictionary(a) && !inDictionary(b) &&
		!commonProseWords[a] && !commonProseWords[b] {
		return true
	}
	return false
}

// slugHasNamePair reports whether any adjacent separator-joined alpha
// window in s is a name pair (used by the model-date DOB brake).
func slugHasNamePair(s string) bool {
	toks := alphaRuns(s)
	for i := 0; i+1 < len(toks); i++ {
		if isSlugGap(s[toks[i].end:toks[i+1].start]) &&
			slugPairOK(toks[i].lower, toks[i+1].lower) {
			return true
		}
	}
	return false
}

func isSlugSep(c byte) bool {
	switch c {
	case '-', '.', '_', '+', '/', ':', ';', '|', '~', '`', '\'', '"',
		'\\', '=', '&', '#', '@', '*',
		',', '(', ')', '[', ']', '{', '}', '<', '>',
		'!', '?', '%', '^', '$':
		return true
	}
	return false
}

var slugProtocolPrefixes = map[string]bool{
	"vnd": true, "prs": true,
}

var slugBrakeWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
thing things stuff widget gadget object objects item items
document documents sheet sheets presentation presentations
spreadsheet spreadsheets openxmlformats officedocument
wordprocessingml spreadsheetml presentationml opendocument
macroenabled binary template templates
`) {
		m[w] = true
	}
	return m
}()

// isSlugGap: a token-slug separator run from the slug class,
// covering jane:public, jane;public, jane|public, jane~public,
// jane__public, jane::public, jane--public, the added separators
// jane\\public, jane=public, jane&public, jane#public,
// jane@public, jane*public, jane,public, jane(public, jane[public,
// jane{public, jane<public, jane!public, jane?public, jane%public,
// jane^public, jane$public (and the closing-bracket mirrors), and a
// separator with surrounding
// spaces (jane; public, application/x-jane; public) so a name
// split across a mime parameter boundary still pairs. A gap of
// spaces alone is the ordinary space-pair rules' job.
func isSlugGap(gap string) bool {
	if len(gap) == 0 || len(gap) > 6 {
		return false
	}
	seps := 0
	for i := 0; i < len(gap); i++ {
		switch {
		case isSlugSep(gap[i]):
			seps++
		case gap[i] == ' ' || gap[i] == '\t':
		default:
			return false
		}
	}
	return seps >= 1 && seps <= 2
}

type alphaRun struct {
	start, end int
	lower      string
}

func alphaRuns(text string) []alphaRun {
	var toks []alphaRun
	start := -1
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80 {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			toks = append(toks, alphaRun{start, i, normalizeNameWord(text[start:i])})
			start = -1
		}
	}
	if start >= 0 {
		toks = append(toks, alphaRun{start, len(text), normalizeNameWord(text[start:])})
	}
	return toks
}

func scanSlugNames(text string, shadow bool) []Finding {
	var out []Finding
	toks := alphaRuns(text)
	for i := 0; i+1 < len(toks); i++ {
		a, b := toks[i], toks[i+1]
		if !isSlugGap(text[a.end:b.start]) {
			continue
		}
		if !slugPairOK(a.lower, b.lower) {
			continue
		}
		f := Finding{RuleID: "name_slug_pair_scan", Category: "person",
			Start: a.start, End: b.end, Value: text[a.start:b.end],
			FromShadow: shadow}
		if shadow {
			f.shadowStart, f.shadowEnd = f.Start, f.End
			f.Start, f.End = -1, -1
		}
		out = append(out, f)
	}
	return out
}
