package rates

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

type canonicalJSONNumber string

const MaxEvidenceDepth = 32

func (number canonicalJSONNumber) MarshalJSON() ([]byte, error) {
	if number == "" {
		return nil, ErrInvalidEvidence
	}
	return []byte(number), nil
}

func canonicalJSONObject(payload []byte) ([]byte, error) {
	if len(payload) == 0 ||
		len(payload) > MaxEvidenceBytes ||
		!utf8.Valid(payload) {
		return nil, ErrInvalidEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	value, err := decodeCanonicalJSONValue(decoder, 1)
	if err != nil {
		return nil, ErrInvalidEvidence
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, ErrInvalidEvidence
	}
	if token, err := decoder.Token(); !errors.Is(err, io.EOF) ||
		token != nil {
		return nil, ErrInvalidEvidence
	}
	canonical, err := json.Marshal(value)
	if err != nil ||
		len(canonical) == 0 ||
		len(canonical) > MaxEvidenceBytes {
		return nil, ErrInvalidEvidence
	}
	return canonical, nil
}

func decodeCanonicalJSONValue(
	decoder *json.Decoder,
	depth int,
) (any, error) {
	if depth < 1 || depth > MaxEvidenceDepth {
		return nil, ErrInvalidEvidence
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			object := make(map[string]any)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, ErrInvalidEvidence
				}
				if _, duplicate := object[key]; duplicate {
					return nil, ErrInvalidEvidence
				}
				child, err := decodeCanonicalJSONValue(
					decoder,
					depth+1,
				)
				if err != nil {
					return nil, err
				}
				object[key] = child
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return nil, ErrInvalidEvidence
			}
			return object, nil
		case '[':
			array := make([]any, 0)
			for decoder.More() {
				child, err := decodeCanonicalJSONValue(
					decoder,
					depth+1,
				)
				if err != nil {
					return nil, err
				}
				array = append(array, child)
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return nil, ErrInvalidEvidence
			}
			return array, nil
		default:
			return nil, ErrInvalidEvidence
		}
	case json.Number:
		canonical, err := canonicalizeJSONNumber(value.String())
		if err != nil {
			return nil, err
		}
		return canonicalJSONNumber(canonical), nil
	case string, bool, nil:
		return value, nil
	default:
		return nil, ErrInvalidEvidence
	}
}

func canonicalizeJSONNumber(value string) (string, error) {
	if value == "" {
		return "", ErrInvalidEvidence
	}
	negative := value[0] == '-'
	if negative {
		value = value[1:]
	}

	exponent := 0
	if exponentIndex := strings.IndexAny(value, "eE"); exponentIndex >= 0 {
		parsed, err := strconv.ParseInt(
			value[exponentIndex+1:],
			10,
			32,
		)
		if err != nil ||
			parsed < -MaxEvidenceBytes ||
			parsed > MaxEvidenceBytes {
			return "", ErrInvalidEvidence
		}
		exponent = int(parsed)
		value = value[:exponentIndex]
	}

	integerPart := value
	fractionalPart := ""
	if decimalPoint := strings.IndexByte(value, '.'); decimalPoint >= 0 {
		integerPart = value[:decimalPoint]
		fractionalPart = value[decimalPoint+1:]
	}
	if integerPart == "" {
		return "", ErrInvalidEvidence
	}
	digits := integerPart + fractionalPart
	decimalPosition := len(integerPart) + exponent
	if decimalPosition < -MaxEvidenceBytes ||
		decimalPosition > MaxEvidenceBytes {
		return "", ErrInvalidEvidence
	}

	var expanded string
	switch {
	case decimalPosition <= 0:
		expanded = "0." +
			strings.Repeat("0", -decimalPosition) +
			digits
	case decimalPosition >= len(digits):
		expanded = digits +
			strings.Repeat("0", decimalPosition-len(digits))
	default:
		expanded = digits[:decimalPosition] +
			"." +
			digits[decimalPosition:]
	}

	parts := strings.SplitN(expanded, ".", 2)
	integerPart = strings.TrimLeft(parts[0], "0")
	if integerPart == "" {
		integerPart = "0"
	}
	fractionalPart = ""
	if len(parts) == 2 {
		fractionalPart = strings.TrimRight(parts[1], "0")
	}
	if integerPart == "0" && fractionalPart == "" {
		return "0", nil
	}
	canonical := integerPart
	if fractionalPart != "" {
		canonical += "." + fractionalPart
	}
	if negative {
		canonical = "-" + canonical
	}
	if len(canonical) > MaxEvidenceBytes {
		return "", ErrInvalidEvidence
	}
	return canonical, nil
}
