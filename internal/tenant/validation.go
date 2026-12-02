package tenant

import (
	"encoding/hex"
	"strings"
	"time"
	"unicode/utf8"
)

func validateMerchantNo(value string) bool {
	return validatePublicReference(value, "m_", 3, 32)
}

func validateStoreNo(value string) bool {
	return validatePublicReference(value, "s_", 3, 32)
}

func validateKeyID(value string) bool {
	if len(value) != len(adminAPIKeyIDPrefix)+adminAPIKeyIDEncodedSize ||
		!strings.HasPrefix(value, adminAPIKeyIDPrefix) {
		return false
	}
	for _, character := range []byte(value[len(adminAPIKeyIDPrefix):]) {
		if !(character >= 'a' && character <= 'z') &&
			!(character >= '2' && character <= '7') {
			return false
		}
	}
	return true
}

func validatePublicReference(
	value string,
	prefix string,
	minLength int,
	maxLength int,
) bool {
	if len(value) < minLength ||
		len(value) > maxLength ||
		len(value) <= len(prefix) ||
		value[:len(prefix)] != prefix {
		return false
	}
	suffix := value[len(prefix):]
	if !isASCIILetterOrDigit(suffix[0]) ||
		!isASCIILetterOrDigit(suffix[len(suffix)-1]) {
		return false
	}
	previousUnderscore := false
	for index := range len(suffix) {
		character := suffix[index]
		switch {
		case isASCIILetterOrDigit(character):
			previousUnderscore = false
		case character == '_' && !previousUnderscore:
			previousUnderscore = true
		default:
			return false
		}
	}
	return true
}

func isASCIILetterOrDigit(character byte) bool {
	return character >= 'a' && character <= 'z' ||
		character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9'
}

func validMerchant(item Merchant) bool {
	return validateMerchantNo(item.MerchantNo) &&
		validBoundedText(item.Name, 1, 160) &&
		validStatus(item.Status, "ACTIVE", "SUSPENDED", "DISABLED") &&
		item.Version >= 1 &&
		validBoundedText(item.Timezone, 1, 64) &&
		!strings.ContainsAny(item.Timezone, " \t\r\n") &&
		validCurrency(item.DefaultPricingCurrency) &&
		item.DefaultMarkupBPS >= 0 &&
		item.DefaultMarkupBPS <= 10000 &&
		validRecordTimes(item.CreatedAt, item.UpdatedAt)
}

func validStore(item Store) bool {
	return validateMerchantNo(item.MerchantNo) &&
		validateStoreNo(item.StoreNo) &&
		validBoundedText(item.Name, 1, 160) &&
		validDomain(item.Domain) &&
		validStatus(item.Status, "ACTIVE", "SUSPENDED", "DISABLED") &&
		item.Version >= 1 &&
		validCurrency(item.DefaultPricingCurrency) &&
		validStatus(item.MatchingMode, "SHARED_EXACT", "EXCLUSIVE_ADDRESS") &&
		item.InvoiceTTLSeconds >= 60 &&
		item.InvoiceTTLSeconds <= 86400 &&
		item.LatePaymentWindowSecs >= 0 &&
		item.LatePaymentWindowSecs <= 2592000 &&
		item.MarkupBPS >= 0 &&
		item.MarkupBPS <= 10000 &&
		validRecordTimes(item.CreatedAt, item.UpdatedAt)
}

func validAPIKeyMetadata(item APIKeyMetadata) bool {
	if !validateMerchantNo(item.MerchantNo) ||
		!validateStoreNo(item.StoreNo) ||
		!validateKeyID(item.KeyID) ||
		!validFingerprint(item.SecretFingerprint) ||
		!validStatus(item.Status, "ACTIVE", "REVOKED") ||
		len(item.Permissions) != 1 ||
		item.Permissions[0] != adminAPIKeyPermission ||
		item.AllowedIPs == nil ||
		!validNormalizedAdminAPIKeyAllowedIPs(item.AllowedIPs) ||
		item.Version < 1 ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	if item.ExpiresAt != nil &&
		(!validCanonicalAdminAPIKeyExpiry(*item.ExpiresAt) ||
			!item.ExpiresAt.After(item.CreatedAt)) {
		return false
	}
	if item.LastUsedAt != nil &&
		(item.LastUsedAt.IsZero() ||
			item.LastUsedAt.Before(item.CreatedAt)) {
		return false
	}
	if item.RevokedAt != nil &&
		(item.RevokedAt.IsZero() ||
			item.RevokedAt.Before(item.CreatedAt) ||
			item.RevokedAt.After(item.UpdatedAt)) {
		return false
	}
	switch item.Status {
	case "ACTIVE":
		return item.Version == 1 && item.RevokedAt == nil
	case "REVOKED":
		return item.Version == 2 && item.RevokedAt != nil
	default:
		return false
	}
}

func validBoundedText(value string, minimum int, maximum int) bool {
	if !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	length := utf8.RuneCountInString(value)
	return length >= minimum && length <= maximum
}

func validDomain(value string) bool {
	return len(value) >= 1 &&
		len(value) <= 253 &&
		value == strings.ToLower(value) &&
		!strings.ContainsAny(value, ":/ \t\r\n") &&
		!strings.HasPrefix(value, ".") &&
		!strings.HasSuffix(value, ".") &&
		!strings.Contains(value, "..")
}

func validStatus(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func validRecordTimes(createdAt time.Time, updatedAt time.Time) bool {
	return !createdAt.IsZero() &&
		!updatedAt.IsZero() &&
		!updatedAt.Before(createdAt)
}

func validCanonicalAdminAPIKeyExpiry(value time.Time) bool {
	return !value.IsZero() &&
		value.Location() == time.UTC &&
		value.Nanosecond()%int(time.Microsecond) == 0
}

func validFingerprint(value string) bool {
	if len(value) != 16 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validPermissionCode(value string) bool {
	if len(value) < 3 || len(value) > 129 ||
		strings.Count(value, ".") != 1 {
		return false
	}
	separator := strings.IndexByte(value, '.')
	return validPermissionComponent(value[:separator]) &&
		validPermissionComponent(value[separator+1:])
}

func validPermissionComponent(value string) bool {
	if len(value) == 0 ||
		len(value) > 64 ||
		value[0] < 'a' ||
		value[0] > 'z' ||
		value[len(value)-1] == '_' {
		return false
	}
	previousUnderscore := false
	for _, character := range []byte(value) {
		switch {
		case character >= 'a' && character <= 'z':
			previousUnderscore = false
		case character >= '0' && character <= '9':
			previousUnderscore = false
		case character == '_' && !previousUnderscore:
			previousUnderscore = true
		default:
			return false
		}
	}
	return true
}
