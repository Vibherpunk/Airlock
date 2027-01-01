package detector

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

var exactAirlockTokenRe = regexp.MustCompile(`(?i)^airlock_[a-z0-9]+_\d{2,}$`)

// secretRules returns high-recall, low-false-positive credential detectors.
// Handles underscore-prefixed env vars (OPENAI_API_KEY, DB_PASSWORD, AWS_SECRET_ACCESS_KEY),
// camelCase config keys (clientSecret, dbPass, refreshToken), DB/HTTP credential URIs
// (including empty usernames and '@' inside passwords), PEM/SSH keys, JWTs, and provider keys.
func secretRules() []regexRule {
	return []regexRule{
		{
			id:       "secret_private_key_pem",
			category: CatSecret,
			re:       regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]{16,}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`),
		},
		{
			id:       "secret_private_key_header",
			category: CatSecret,
			re:       regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`),
		},
		{
			id:       "secret_openai_key",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9-])(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])`),
			group:    1,
		},
		{
			id:       "secret_anthropic_key",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9-])(sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])`),
			group:    1,
		},
		{
			id:       "secret_stripe_key",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,})(?:$|[^A-Za-z0-9])`),
			group:    1,
		},
		{
			id:       "secret_github_token",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})(?:$|[^A-Za-z0-9_])`),
			group:    1,
		},
		{
			id:       "secret_aws_access_key",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})(?:$|[^A-Z0-9])`),
			group:    1,
		},
		{
			id:       "secret_aws_secret_key",
			category: CatSecret,
			re:       regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])(?:[A-Z0-9_]*AWS_SECRET(?:_ACCESS)?_KEY|aws_secret_access_key|awsSecretAccessKey)['"]?\s*[:=]\s*['"]?([A-Za-z0-9/+=]{32,64})['"]?`),
			group:    1,
		},
		{
			id:       "secret_google_api_key",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9\-_])(AIza[0-9A-Za-z\-_]{35})(?:$|[^A-Za-z0-9\-_])`),
			group:    1,
		},
		{
			id:       "secret_slack_token",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9-])(xox(?:b|a|p|r|s|e)-[0-9A-Za-z-]{10,})(?:$|[^A-Za-z0-9-])`),
			group:    1,
		},
		{
			id:       "secret_openrouter_key",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9-])(sk-or-v1-[0-9a-fA-F]{32,})(?:$|[^0-9a-fA-F])`),
			group:    1,
		},
		{
			id:       "secret_huggingface_token",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9])(hf_[A-Za-z0-9]{24,})(?:$|[^A-Za-z0-9])`),
			group:    1,
		},
		{
			id:       "secret_twilio_key",
			category: CatSecret,
			re:       regexp.MustCompile(`\b(SK[0-9a-fA-F]{32})\b`),
			group:    1,
		},
		{
			id:       "secret_sendgrid_key",
			category: CatSecret,
			re:       regexp.MustCompile(`\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{24,})\b`),
			group:    1,
		},
		{
			// JWT incl. short signature (<16), alg:none with empty
			// signature (trailing dot), and empty payload (e30 = {}).
			// Validator decodes header/payload so dotted lookalikes
			// without a JSON alg header do not fire.
			id:       "secret_jwt",
			category: CatSecret,
			re:       regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])((?:eyJ[A-Za-z0-9_-]{4,}|e30)\.(?:eyJ[A-Za-z0-9_-]{2,}|e30)\.[A-Za-z0-9_-]*={0,2})(?:$|[^A-Za-z0-9_=-])`),
			group:    1,
			validate: func(val, _ string) bool { return IsJWT(val) },
		},
		{
			id:       "secret_credential_uri",
			category: CatSecret,
			// Supports DB URIs, empty username (redis://:pass@host), HTTP/SFTP/SMTP credential URIs, and '@' inside passwords.
			re:    regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|https?|sftp|ftp|smtps?)://[^\s'"<>:@/]*:([^\s'"<>/]{4,})@[^\s'"<>/@]+`),
			group: 1,
			validate: func(pass, _ string) bool {
				return !isPlaceholderValue(pass) && !strings.HasPrefix(pass, "$")
			},
		},
		{
			id:       "secret_bearer_header",
			category: CatSecret,
			re:       regexp.MustCompile(`(?i)\bAuthorization['"]?\s*[:=]\s*['"]?(?:Bearer|Basic)\s+([A-Za-z0-9_\-\./+=]{12,})`),
			group:    1,
			validate: func(val, _ string) bool {
				return !isPlaceholderValue(val) && !strings.HasPrefix(val, "$")
			},
		},
		{
			// Matches SNAKE_CASE, kebab-case, camelCase, and JSON-quoted credential assignments.
			id:       "secret_env_assignment",
			category: CatSecretAssignment,
			re:       regexp.MustCompile("(?i)(?:^|[\\s,{(\"'])(?:[A-Z0-9_-]*(?:API[_-]?KEY|SECRET(?:[_-]?KEY)?|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN|PRIVATE[_-]?KEY|PASSWORD|PASSWD|DB[_-]?PASS|STRIPE[_-]?KEY|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|CLIENT[_-]?SECRET|REFRESH[_-]?TOKEN|SESSION[_-]?TOKEN|BEARER[_-]?TOKEN|MASTER[_-]?KEY|WEBHOOK[_-]?SECRET|GITHUB[_-]?TOKEN))['\"]?\\s*[:=]\\s*['\"]?([^\\s'\"`\\n\\r}\\]]{8,})['\"]?"),
			group:    1,
			validate: func(val, _ string) bool {
				val = strings.TrimRight(val, ",;")
				if len(val) < 8 || isPlaceholderValue(val) {
					return false
				}
				// Only exempt actual env-reference syntax at the start of the expression.
				if strings.HasPrefix(val, "$") || strings.HasPrefix(val, "os.getenv(") || strings.HasPrefix(val, "os.Getenv(") || strings.HasPrefix(val, "process.env.") || strings.HasPrefix(val, "env::var(") {
					return false
				}
				if len(val) >= 12 && ShannonEntropy(val) >= 2.8 {
					return true
				}
				return hasMixedSecretClasses(val)
			},
		},
		{
			id:       "secret_generic_high_entropy_key",
			category: CatSecretHeuristic,
			re:       regexp.MustCompile(`(?i)(?:^|[\s,{("'])(?:[a-z0-9_-]*(?:_key|_token|_secret|_passwd|_password|Key|Token|Secret|Password))['"]?\s*[:=]\s*['"]([A-Za-z0-9_\-\./+=!@#$%^&*]{16,})['"]`),
			group:    1,
			validate: func(val, _ string) bool {
				if isPlaceholderValue(val) || strings.HasPrefix(val, "$") {
					return false
				}
				return ShannonEntropy(val) >= 3.4
			},
		},
		{
			id:       "secret_ssh_private_openssh",
			category: CatSecret,
			re:       regexp.MustCompile(`b3BlbnNzaC1rZXktdjE`),
		},
	}
}

func isPlaceholderValue(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	if exactAirlockTokenRe.MatchString(lv) {
		return true
	}
	placeholders := []string{
		"changeme", "change_me", "your_api_key", "your-api-key", "replace_me",
		"placeholder", "example", "dummy", "redacted", "<redacted>", "xxxxx",
		"test_key", "fake_key", "not_set", "none", "null", "undefined", "localhost",
		"password", "secret", "token", "my_secret", "insert_here", "todo",
	}
	for _, p := range placeholders {
		if lv == p || strings.HasPrefix(lv, "your_") || strings.HasPrefix(lv, "your-") || strings.HasPrefix(lv, "<") {
			return true
		}
	}
	if len(lv) >= 4 {
		same := true
		for i := 1; i < len(lv); i++ {
			if lv[i] != lv[0] {
				same = false
				break
			}
		}
		if same {
			return true
		}
	}
	return false
}

func hasMixedSecretClasses(s string) bool {
	var lower, upper, digit, sym bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			sym = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, sym} {
		if b {
			classes++
		}
	}
	return classes >= 3
}

// IsJWT reports whether s is a JWT-shaped token: base64url header JSON
// carrying an "alg" string, base64url payload JSON object (possibly the
// empty object e30), and a signature segment of any length including
// empty (alg:none). Used by the detector rule and by the schema walker's
// typed-opaque drop so both agree on short/unsigned forms.
func IsJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, seg := range parts {
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				c == '-' || c == '_' || c == '=') {
				return false
			}
		}
	}
	header, ok := decodeJWTSegment(parts[0])
	if !ok {
		return false
	}
	var hdr map[string]any
	if json.Unmarshal(header, &hdr) != nil {
		return false
	}
	alg, ok := hdr["alg"].(string)
	if !ok || alg == "" {
		return false
	}
	payload, ok := decodeJWTSegment(parts[1])
	if !ok {
		return false
	}
	var pl map[string]any
	if json.Unmarshal(payload, &pl) != nil {
		return false
	}
	return true
}

func decodeJWTSegment(seg string) ([]byte, bool) {
	if seg == "" {
		return nil, false
	}
	padded := strings.TrimRight(seg, "=")
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	b, err := base64.URLEncoding.DecodeString(padded)
	if err != nil {
		return nil, false
	}
	return b, true
}
