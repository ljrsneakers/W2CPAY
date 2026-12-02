package rates

import (
	"math/big"
	"strings"
)

// RateDirection describes how a provider product is mapped to Pair. DIRECT
// already means PricingUnit per one PaymentUnit. INVERSE means the provider
// returned PaymentUnit per one PricingUnit and therefore requires an exact
// decimal reciprocal.
type RateDirection string

const (
	DirectionDirect  RateDirection = "DIRECT"
	DirectionInverse RateDirection = "INVERSE"
)

func (direction RateDirection) Valid() bool {
	return direction == DirectionDirect ||
		direction == DirectionInverse
}

// RoundingMode is explicit because an inverse generally cannot be represented
// exactly at PostgreSQL numeric(38,18) scale.
type RoundingMode string

const (
	RoundingHalfEven RoundingMode = "HALF_EVEN"
	RoundingCeiling  RoundingMode = "CEILING"
)

func (mode RoundingMode) Valid() bool {
	return mode == RoundingHalfEven || mode == RoundingCeiling
}

// NormalizeProviderRate converts a provider product into the canonical Pair
// direction: PricingUnit units per one PaymentUnit unit. No binary floating
// point is used.
func NormalizeProviderRate(
	rate Decimal,
	direction RateDirection,
	rounding RoundingMode,
) (Decimal, error) {
	canonical, err := canonicalPositiveDecimal(rate)
	if err != nil {
		return Decimal{}, err
	}
	if !direction.Valid() {
		return Decimal{}, ErrInvalidDirection
	}
	if !rounding.Valid() {
		return Decimal{}, ErrInvalidRounding
	}
	if direction == DirectionDirect {
		return canonical, nil
	}
	return reciprocalCanonical(canonical, rounding)
}

// Reciprocal returns 1/rate rounded to numeric(38,18). Zero and values whose
// reciprocal rounds to zero or exceeds numeric(38,18) are rejected.
func Reciprocal(
	rate Decimal,
	rounding RoundingMode,
) (Decimal, error) {
	canonical, err := canonicalPositiveDecimal(rate)
	if err != nil {
		return Decimal{}, err
	}
	if !rounding.Valid() {
		return Decimal{}, ErrInvalidRounding
	}
	return reciprocalCanonical(canonical, rounding)
}

func reciprocalCanonical(
	rate Decimal,
	rounding RoundingMode,
) (Decimal, error) {
	integerPart, fractionalPart := splitDecimal(rate.String())
	coefficient := new(big.Int)
	if _, ok := coefficient.SetString(
		integerPart+fractionalPart,
		10,
	); !ok || coefficient.Sign() <= 0 {
		return Decimal{}, ErrInvalidDecimal
	}

	// rate = coefficient / 10^inputScale. To produce an 18-scale reciprocal,
	// divide 10^(inputScale+18) by coefficient and round the integer quotient.
	numerator := new(big.Int).Exp(
		big.NewInt(10),
		big.NewInt(int64(len(fractionalPart)+MaxDecimalScale)),
		nil,
	)
	quotient := new(big.Int)
	remainder := new(big.Int)
	quotient.QuoRem(numerator, coefficient, remainder)

	if remainder.Sign() != 0 {
		increment := rounding == RoundingCeiling
		if rounding == RoundingHalfEven {
			twiceRemainder := new(big.Int).Lsh(
				new(big.Int).Set(remainder),
				1,
			)
			comparison := twiceRemainder.Cmp(coefficient)
			increment = comparison > 0 ||
				(comparison == 0 && quotient.Bit(0) == 1)
		}
		if increment {
			quotient.Add(quotient, big.NewInt(1))
		}
	}
	if quotient.Sign() <= 0 {
		return Decimal{}, ErrInvalidDecimal
	}
	return decimalFromScaledInteger(quotient, MaxDecimalScale)
}

func decimalFromScaledInteger(
	value *big.Int,
	scale int,
) (Decimal, error) {
	if value == nil || value.Sign() <= 0 || scale < 0 {
		return Decimal{}, ErrInvalidDecimal
	}
	digits := value.String()
	var encoded string
	if scale == 0 {
		encoded = digits
	} else if len(digits) <= scale {
		encoded = "0." +
			strings.Repeat("0", scale-len(digits)) +
			digits
	} else {
		split := len(digits) - scale
		encoded = digits[:split] + "." + digits[split:]
	}
	return ParsePositiveDecimal(encoded)
}

func canonicalPositiveDecimal(rate Decimal) (Decimal, error) {
	if !rate.Positive() {
		return Decimal{}, ErrInvalidDecimal
	}
	canonical, err := ParsePositiveDecimal(rate.String())
	if err != nil || canonical.String() != rate.String() {
		return Decimal{}, ErrInvalidDecimal
	}
	return canonical, nil
}
