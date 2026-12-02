package paymentintent

import "strings"

const (
	maxNumericIntegerDigits = 20
	maxNumericScale         = 18
)

// normalizePositiveAmount accepts only PostgreSQL numeric(38,18)-compatible
// ordinary decimal notation. Signs, exponents, separators, NaN and infinity
// are intentionally rejected. The returned form is exact and never passes
// through binary floating point.
func normalizePositiveAmount(value string) (string, bool) {
	if value == "" || len(value) > 64 {
		return "", false
	}

	decimalPoint := -1
	for index := 0; index < len(value); index++ {
		switch character := value[index]; {
		case character >= '0' && character <= '9':
		case character == '.' && decimalPoint == -1:
			decimalPoint = index
		default:
			return "", false
		}
	}
	if decimalPoint == 0 ||
		decimalPoint == len(value)-1 {
		return "", false
	}

	integerPart := value
	fractionalPart := ""
	if decimalPoint >= 0 {
		integerPart = value[:decimalPoint]
		fractionalPart = value[decimalPoint+1:]
	}
	if len(fractionalPart) > maxNumericScale {
		return "", false
	}

	integerPart = strings.TrimLeft(integerPart, "0")
	if integerPart == "" {
		integerPart = "0"
	}
	if len(integerPart) > maxNumericIntegerDigits {
		return "", false
	}
	fractionalPart = strings.TrimRight(fractionalPart, "0")
	if integerPart == "0" && fractionalPart == "" {
		return "", false
	}
	if fractionalPart == "" {
		return integerPart, true
	}
	return integerPart + "." + fractionalPart, true
}

func normalizeNonNegativeAmount(value string) (string, bool) {
	if normalized, ok := normalizePositiveAmount(value); ok {
		return normalized, true
	}
	if value == "" || len(value) > 64 {
		return "", false
	}
	decimalPoint := -1
	for index := 0; index < len(value); index++ {
		switch character := value[index]; {
		case character >= '0' && character <= '9':
		case character == '.' && decimalPoint == -1:
			decimalPoint = index
		default:
			return "", false
		}
	}
	if decimalPoint == 0 || decimalPoint == len(value)-1 {
		return "", false
	}
	integerPart := value
	fractionalPart := ""
	if decimalPoint >= 0 {
		integerPart = value[:decimalPoint]
		fractionalPart = value[decimalPoint+1:]
	}
	if len(fractionalPart) > maxNumericScale {
		return "", false
	}
	integerPart = strings.TrimLeft(integerPart, "0")
	if integerPart == "" {
		integerPart = "0"
	}
	if len(integerPart) > maxNumericIntegerDigits {
		return "", false
	}
	fractionalPart = strings.TrimRight(fractionalPart, "0")
	if fractionalPart == "" {
		return integerPart, true
	}
	return integerPart + "." + fractionalPart, true
}

func compareNormalizedAmounts(left string, right string) int {
	leftInteger, leftFraction := splitNormalizedAmount(left)
	rightInteger, rightFraction := splitNormalizedAmount(right)
	if len(leftInteger) < len(rightInteger) {
		return -1
	}
	if len(leftInteger) > len(rightInteger) {
		return 1
	}
	if leftInteger < rightInteger {
		return -1
	}
	if leftInteger > rightInteger {
		return 1
	}
	scale := len(leftFraction)
	if len(rightFraction) > scale {
		scale = len(rightFraction)
	}
	leftFraction += strings.Repeat("0", scale-len(leftFraction))
	rightFraction += strings.Repeat("0", scale-len(rightFraction))
	switch {
	case leftFraction < rightFraction:
		return -1
	case leftFraction > rightFraction:
		return 1
	default:
		return 0
	}
}

func splitNormalizedAmount(value string) (string, string) {
	index := strings.IndexByte(value, '.')
	if index < 0 {
		return value, ""
	}
	return value[:index], value[index+1:]
}
