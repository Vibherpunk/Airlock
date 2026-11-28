package detector

import (
	"regexp"
	"strings"
)

var (
	routingCtxRe = regexp.MustCompile(`(?i)\b(?:routing|aba|rtn|wire|ach|transit|bank)\b`)
	acctCtxRe    = regexp.MustCompile(`(?i)\b(?:bank\s*account|checking\s*(?:acct|account)|savings\s*(?:acct|account)|account\s*(?:no|num|number|#)|wire\s+account|brokerage\s*(?:acct|account)|dda)\b`)
	swiftCtxRe   = regexp.MustCompile(`(?i)\b(?:swift|bic|wire\s+transfer|international\s+wire)\b`)
	taxDocCtxRe  = regexp.MustCompile(`(?i)\b(?:form\s*(?:1040|1099|w-?2|k-?1|1120|1065)|schedule\s*[a-e]\b|adjusted\s+gross\s+income|taxable\s+income|federal\s+tax\s+withheld|quickbooks\s+balance\s+sheet|general\s+ledger\s+export)\b`)
)

func financeRules() []regexRule {
	return []regexRule{
		{
			// Luhn-validated payment cards (supports '-', ' ', or '.' separators and non-digit prefixes).
			id:       "finance_payment_card",
			category: CatFinanceCard,
			re:       regexp.MustCompile(`(?:^|[^0-9])(\d(?:[ .-]?\d){12,18})(?:$|[^0-9])`),
			group:    1,
			validate: func(val, _ string) bool {
				return ValidPaymentCard(val)
			},
		},
		{
			// Case-insensitive Mod-97 validated IBAN.
			id:       "finance_iban",
			category: CatFinanceAccount,
			re:       regexp.MustCompile(`(?i)\b([A-Z]{2}\d{2}[ -]?(?:[A-Z0-9]{4}[ -]?){2,7}[A-Z0-9]{1,4})\b`),
			group:    1,
			validate: func(val, _ string) bool {
				return ValidIBAN(val)
			},
		},
		{
			// Checksum-validated 9-digit US ABA routing number in banking context.
			id:       "finance_aba_routing",
			category: CatFinanceAccount,
			re:       regexp.MustCompile(`(?:^|[^0-9])(\d{9})(?:$|[^0-9])`),
			group:    1,
			validate: func(val, ctx string) bool {
				return routingCtxRe.MatchString(ctx) && ValidABARouting(val)
			},
		},
		{
			// Bank / checking / savings / brokerage account number (with or without punctuation separator).
			id:       "finance_bank_account",
			category: CatFinanceAccount,
			re:       regexp.MustCompile(`(?i)\b(?:(?:bank|checking|savings|brokerage|wire|dda)\s*(?:account|acct)|account\s*(?:no|num|number|#))\s*(?:no|num|number|#)?\s*(?:is|[:=#-])?\s*([0-9][0-9 -]{5,18}[0-9])\b`),
			group:    1,
			validate: func(val, ctx string) bool {
				d := DigitsOnly(val)
				return len(d) >= 6 && len(d) <= 17 && acctCtxRe.MatchString(ctx)
			},
		},
		{
			// SWIFT / BIC code in wire context.
			id:       "finance_swift_wire",
			category: CatFinanceAccount,
			re:       regexp.MustCompile(`(?i)\b(?:swift|bic)\s*(?:code)?\s*(?:is|[:=#-])?\s*([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b`),
			group:    1,
			validate: func(_, ctx string) bool {
				return swiftCtxRe.MatchString(ctx)
			},
		},
		{
			// Sensitive tax / accounting statement payload combined with dollar figures or tax IDs.
			id:       "finance_tax_statement",
			category: CatFinanceAccount,
			re:       taxDocCtxRe,
			group:    0,
			validate: func(_, ctx string) bool {
				lc := strings.ToLower(ctx)
				return strings.Contains(ctx, "$") || strings.Contains(lc, "ein") || strings.Contains(lc, "ssn") || strings.Contains(lc, "box 1")
			},
		},
	}
}
