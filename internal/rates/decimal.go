package rates

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	MaxDecimalIntegerDigits = 20
	MaxDecimalScale         = 18
	maxDecimalInputLength   = 64
)

// Decimal is an exact, canonical, non-negative numeric(38,18)-compatible
// decimal. Its zero value is invalid. It never passes through binary floating
// point.
type Decimal struct {
	canonical string
}

// ParseDecimal accepts ordinary unsigned decimal notation, including zero.
// Signs, exponents, separators, whitespace, NaN, infinity, and incomplete
// decimals are rejected.
func ParseDecimal(value string) (Decimal, error) {
	return parseDecimal(value, true)
}

// ParsePositiveDecimal applies ParseDecimal and additionally rejects zero.
func ParsePositiveDecimal(value string) (Decimal, error) {
	return parseDecimal(value, false)
}

func parseDecimal(value string, allowZero bool) (Decimal, error) {
	if value == "" || len(value) > maxDecimalInputLength {
		return Decimal{}, ErrInvalidDecimal
	}

	decimalPoint := -1
	for index := 0; index < len(value); index++ {
		switch character := value[index]; {
		case character >= '0' && character <= '9':
		case character == '.' && decimalPoint == -1:
			decimalPoint = index
		default:
			return Decimal{}, ErrInvalidDecimal
		}
	}
	if decimalPoint == 0 || decimalPoint == len(value)-1 {
		return Decimal{}, ErrInvalidDecimal
	}

	integerPart := value
	fractionalPart := ""
	if decimalPoint >= 0 {
		integerPart = value[:decimalPoint]
		fractionalPart = value[decimalPoint+1:]
	}
	if len(fractionalPart) > MaxDecimalScale {
		return Decimal{}, ErrInvalidDecimal
	}

	integerPart = strings.TrimLeft(integerPart, "0")
	if integerPart == "" {
		integerPart = "0"
	}
	if len(integerPart) > MaxDecimalIntegerDigits {
		return Decimal{}, ErrInvalidDecimal
	}
	fractionalPart = strings.TrimRight(fractionalPart, "0")
	if !allowZero && integerPart == "0" && fractionalPart == "" {
		return Decimal{}, ErrInvalidDecimal
	}

	canonical := integerPart
	if fractionalPart != "" {
		canonical += "." + fractionalPart
	}
	return Decimal{canonical: canonical}, nil
}

func (decimal Decimal) String() string {
	return decimal.canonical
}

func (decimal Decimal) Valid() bool {
	return decimal.canonical != ""
}

func (decimal Decimal) Zero() bool {
	return decimal.canonical == "0"
}

func (decimal Decimal) Positive() bool {
	return decimal.Valid() && !decimal.Zero()
}

// Compare returns -1, 0, or 1 without converting either value to floating
// point.
func (decimal Decimal) Compare(other Decimal) (int, error) {
	if !decimal.Valid() || !other.Valid() {
		return 0, ErrInvalidDecimal
	}
	leftInteger, leftFraction := splitDecimal(decimal.canonical)
	rightInteger, rightFraction := splitDecimal(other.canonical)
	switch {
	case len(leftInteger) < len(rightInteger):
		return -1, nil
	case len(leftInteger) > len(rightInteger):
		return 1, nil
	case leftInteger < rightInteger:
		return -1, nil
	case leftInteger > rightInteger:
		return 1, nil
	}
	scale := max(len(leftFraction), len(rightFraction))
	leftFraction += strings.Repeat("0", scale-len(leftFraction))
	rightFraction += strings.Repeat("0", scale-len(rightFraction))
	switch {
	case leftFraction < rightFraction:
		return -1, nil
	case leftFraction > rightFraction:
		return 1, nil
	default:
		return 0, nil
	}
}

func splitDecimal(value string) (string, string) {
	index := strings.IndexByte(value, '.')
	if index < 0 {
		return value, ""
	}
	return value[:index], value[index+1:]
}

func (decimal Decimal) MarshalText() ([]byte, error) {
	if !decimal.Valid() {
		return nil, ErrInvalidDecimal
	}
	return []byte(decimal.canonical), nil
}

func (decimal Decimal) MarshalJSON() ([]byte, error) {
	if !decimal.Valid() {
		return nil, ErrInvalidDecimal
	}
	return json.Marshal(decimal.canonical)
}

func (decimal *Decimal) UnmarshalJSON(encoded []byte) error {
	if decimal == nil {
		return ErrInvalidDecimal
	}
	var value string
	if err := json.Unmarshal(encoded, &value); err != nil {
		return fmt.Errorf("%w: decimal must be a JSON string", ErrInvalidDecimal)
	}
	parsed, err := ParseDecimal(value)
	if err != nil {
		return err
	}
	*decimal = parsed
	return nil
}
