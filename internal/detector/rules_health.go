package detector

import (
	"regexp"
	"strings"
)

var (
	npiCtxRe     = regexp.MustCompile(`(?i)\b(?:npi|national\s+provider|prescriber|provider\s*id)\b`)
	deaCtxRe     = regexp.MustCompile(`(?i)\b(?:dea|prescriber|controlled\s+substance|rx|prescription)\b`)
	phiCtxRe     = regexp.MustCompile(`(?i)\b(?:patient|diagnosis|dx|icd-?10|medical\s+record|mrn|lab\s+result|blood\s+test|a1c|cholesterol|prescription|dosage|mg\s+daily|eob|explanation\s+of\s+benefits|health\s+plan|clinic|hospital|physician|radiology|pathology|hipaa|phi)\b`)
	mbiCtxRe     = regexp.MustCompile(`(?i)\b(?:medicare|mbi|beneficiary|health\s+insurance|member\s*id|policy\s*(?:no|num|number|#))\b`)
	clinicalData = regexp.MustCompile(`(?i)\b(?:blood\s+pressure|hemoglobin|hba1c|ldl|hdl|tsh|creatinine|egfr|biopsy|mri\s+report|ct\s+scan|ekg|ecg|colonoscopy|mammogram|prescribed|refill|pharmacy|allergic\s+to)\b`)
)

func healthRules() []regexRule {
	return []regexRule{
		{
			// Medical Record Number (MRN)
			id:       "health_mrn",
			category: CatHealth,
			re:       regexp.MustCompile(`(?i)\b(?:mrn|medical\s+record\s*(?:no|num|number|#)?)\s*(?:is|[:=#-])?\s*([A-Z0-9-]{5,16})\b`),
			group:    1,
			validate: func(val, _ string) bool {
				for i := 0; i < len(val); i++ {
					if val[i] >= '0' && val[i] <= '9' {
						return true
					}
				}
				return false
			},
		},
		{
			// Luhn-validated 10-digit NPI in provider context.
			id:       "health_npi",
			category: CatHealth,
			re:       regexp.MustCompile(`(?:^|[^0-9])([12]\d{9})(?:$|[^0-9])`),
			group:    1,
			validate: func(val, ctx string) bool {
				return npiCtxRe.MatchString(ctx) && ValidNPI(val)
			},
		},
		{
			// Checksum-validated DEA registration number in prescriber/Rx context.
			id:       "health_dea",
			category: CatHealth,
			re:       regexp.MustCompile(`(?i)\b([A-Z]{2}\d{7})\b`),
			group:    1,
			validate: func(val, ctx string) bool {
				return deaCtxRe.MatchString(ctx) && ValidDEA(val)
			},
		},
		{
			// Case-insensitive US Medicare Beneficiary Identifier (MBI) format.
			id:       "health_medicare_mbi",
			category: CatHealth,
			re:       regexp.MustCompile(`(?i)\b([1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y]{2}\d{2})\b`),
			group:    1,
			validate: func(_, ctx string) bool {
				return mbiCtxRe.MatchString(ctx)
			},
		},
		{
			// Health insurance Member ID / Group ID.
			id:       "health_insurance_member_id",
			category: CatHealth,
			re:       regexp.MustCompile(`(?i)\b(?:member\s*id|subscriber\s*id|health\s*plan\s*id|insurance\s*(?:id|policy))\s*(?:is|[:=#-])?\s*([A-Z0-9-]{6,20})\b`),
			group:    1,
			validate: func(val, ctx string) bool {
				hasDigit := false
				for i := 0; i < len(val); i++ {
					if val[i] >= '0' && val[i] <= '9' {
						hasDigit = true
						break
					}
				}
				return hasDigit && (mbiCtxRe.MatchString(ctx) || phiCtxRe.MatchString(ctx))
			},
		},
		{
			// ICD-10-CM diagnosis codes in clinical context (both dotted E11.9 and 3-char I10).
			id:       "health_icd10_clinical",
			category: CatHealth,
			re:       regexp.MustCompile(`\b([A-TV-Z]\d{2}(?:\.\d{1,4}[A-Z]?)?)\b`),
			group:    1,
			validate: func(val, ctx string) bool {
				if !phiCtxRe.MatchString(ctx) {
					return false
				}
				// Require either dot-form or explicit icd-10 / dx / diagnosis mention for 3-char codes like I10.
				if strings.ContainsRune(val, '.') {
					return true
				}
				lc := strings.ToLower(ctx)
				return strings.Contains(lc, "icd") || strings.Contains(lc, "diagnosis") || strings.Contains(lc, "dx")
			},
		},
		{
			// HL7 / FHIR clinical payloads (supports both raw JSON string and key=value shadow form resourceType=Patient).
			id:       "health_hl7_fhir",
			category: CatHealth,
			re:       regexp.MustCompile(`(?:^|\n)(?:MSH\|[^|\n]*\||PID\|[^|\n]*\|)|(?:"resourceType"\s*:\s*"|resourceType=)(?:Patient|Observation|MedicationRequest|DiagnosticReport|Condition|Claim)\b`),
			group:    0,
		},
		{
			// Clinical lab/record narrative paired with patient context.
			id:       "health_clinical_record",
			category: CatHealth,
			re:       clinicalData,
			group:    0,
			validate: func(_, ctx string) bool {
				lc := strings.ToLower(ctx)
				return strings.Contains(lc, "patient") || strings.Contains(lc, "my ") || strings.Contains(lc, "dob") || strings.Contains(lc, "doctor") || strings.Contains(lc, "dr.") || strings.Contains(lc, "mg")
			},
		},
	}
}
