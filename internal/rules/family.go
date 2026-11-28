package rules

import (
	"strings"
)

// Family represents a rule family classification.
type Family string

const (
	FamilyKeywords Family = "keywords"
	FamilyBlackSEO Family = "blackseo"
	FamilyJS       Family = "js"
	FamilyHtaccess Family = "htaccess"
	FamilyPHP      Family = "php"
	FamilyWP       Family = "wp"
	FamilyOther    Family = "other"
)

// FamilyFromIdentifier classifies a rule into a family based on its identifier.
// Rule naming convention from the INFOKOM-KI/yara-scan-judol ruleset:
//
//	Judol_<digit>             -> keywords
//	Judol_BlackSEO_*          -> blackseo
//	Judol_JS_* / Judol_Javascript_* -> js
//	Judol_Htaccess_*          -> htaccess
//	Judol_PHP_*               -> php
//	Judol_WP_* / Judol_Wordpress_* -> wp
//	otherwise                 -> other
func FamilyFromIdentifier(identifier string) Family {
	lower := strings.ToLower(identifier)

	switch {
	case strings.HasPrefix(lower, "judol_") && isDigitSuffix(lower[6:]):
		return FamilyKeywords
	case strings.HasPrefix(lower, "judol_blackseo_"):
		return FamilyBlackSEO
	case strings.HasPrefix(lower, "judol_js_") || strings.HasPrefix(lower, "judol_javascript_"):
		return FamilyJS
	case strings.HasPrefix(lower, "judol_htaccess_"):
		return FamilyHtaccess
	case strings.HasPrefix(lower, "judol_php_"):
		return FamilyPHP
	case strings.HasPrefix(lower, "judol_wp_") || strings.HasPrefix(lower, "judol_wordpress_"):
		return FamilyWP
	default:
		return FamilyOther
	}
}

// IsTechnicalFamily returns true if the family is a technical family
// (any family except keywords and other).
func IsTechnicalFamily(f Family) bool {
	switch f {
	case FamilyKeywords, FamilyOther:
		return false
	default:
		return true
	}
}

// isDigitSuffix returns true if the string consists only of digits.
func isDigitSuffix(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// CanApplyRemotely returns true if rules of this family can match on remotely fetched content.
// Per PRD 5.3: keywords, blackseo (except htaccess), and js rules apply remotely.
// PHP and WordPress rules are server-side and never expected to match remotely.
func CanApplyRemotely(f Family) bool {
	switch f {
	case FamilyKeywords, FamilyBlackSEO, FamilyJS:
		return true
	case FamilyHtaccess, FamilyPHP, FamilyWP:
		return false
	default:
		return false
	}
}
