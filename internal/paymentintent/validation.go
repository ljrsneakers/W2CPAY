package paymentintent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

func validCurrencyCode(value string) bool {
	return validCode(value, 2, 20)
}

func validCode(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum {
		return false
	}
	for _, character := range []byte(value) {
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func validText(value string, minimum, maximum int) bool {
	if !utf8.ValidString(value) {
		return false
	}
	length := utf8.RuneCountInString(value)
	if length < minimum || length > maximum {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validOptionalText(value string, maximum int) bool {
	return value == "" || validText(value, 1, maximum)
}

func validWebhookEndpointID(value string) bool {
	if value == "" {
		return true
	}
	return validPublicResourceID(value, "whep_")
}

func validPublicResourceID(value string, prefix string) bool {
	if len(value) != len(prefix)+26 ||
		!strings.HasPrefix(value, prefix) {
		return false
	}
	for _, character := range []byte(value[len(prefix):]) {
		if !strings.ContainsRune(
			"0123456789ABCDEFGHJKMNPQRSTVWXYZ",
			rune(character),
		) {
			return false
		}
	}
	return true
}

func validQuotePublicID(value string) bool {
	return validPublicResourceID(value, "q_")
}

func validInternalUUID(value string) bool {
	if len(value) != 36 ||
		value[14] != '7' ||
		!strings.ContainsRune("89ab", rune(value[19])) {
		return false
	}
	for index := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if value[index] != '-' {
				return false
			}
			continue
		}
		character := value[index]
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validTRONAddress(value string) bool {
	return tron.ValidPaymentAddress(value)
}

func validClientIP(value netip.Addr) bool {
	value = value.Unmap()
	return value.IsValid() &&
		!value.IsUnspecified() &&
		value.Zone() == ""
}

func normalizeMetadata(raw []byte) ([]byte, bool) {
	if len(raw) == 0 {
		return []byte("{}"), true
	}
	value, ok := decodeUniqueJSON(raw, 8)
	if !ok {
		return nil, false
	}
	if _, object := value.(map[string]any); !object {
		return nil, false
	}
	canonical, err := json.Marshal(value)
	if err != nil || len(canonical) > 8192 {
		wipeBytes(canonical)
		return nil, false
	}
	return canonical, true
}

func normalizeJSONArray(raw []byte) ([]byte, bool) {
	value, ok := decodeUniqueJSON(raw, 8)
	if !ok {
		return nil, false
	}
	if _, array := value.([]any); !array {
		return nil, false
	}
	canonical, err := json.Marshal(value)
	if err != nil || len(canonical) > 16384 {
		wipeBytes(canonical)
		return nil, false
	}
	return canonical, true
}

func decodeUniqueJSON(raw []byte, maximumDepth int) (any, bool) {
	if len(raw) == 0 || maximumDepth < 1 {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, ok := decodeUniqueJSONValue(decoder, 0, maximumDepth)
	if !ok {
		return nil, false
	}
	if token, err := decoder.Token(); err != io.EOF || token != nil {
		return nil, false
	}
	return value, true
}

func decodeUniqueJSONValue(
	decoder *json.Decoder,
	depth int,
	maximumDepth int,
) (any, bool) {
	if depth >= maximumDepth {
		return nil, false
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, false
	}
	switch typed := token.(type) {
	case json.Delim:
		switch typed {
		case '{':
			object := make(map[string]any)
			for decoder.More() {
				nameToken, nameErr := decoder.Token()
				name, nameOK := nameToken.(string)
				if nameErr != nil || !nameOK {
					return nil, false
				}
				if _, duplicate := object[name]; duplicate {
					return nil, false
				}
				child, childOK := decodeUniqueJSONValue(
					decoder,
					depth+1,
					maximumDepth,
				)
				if !childOK {
					return nil, false
				}
				object[name] = child
			}
			closing, closeErr := decoder.Token()
			return object, closeErr == nil && closing == json.Delim('}')
		case '[':
			array := make([]any, 0)
			for decoder.More() {
				child, childOK := decodeUniqueJSONValue(
					decoder,
					depth+1,
					maximumDepth,
				)
				if !childOK {
					return nil, false
				}
				array = append(array, child)
			}
			closing, closeErr := decoder.Token()
			return array, closeErr == nil && closing == json.Delim(']')
		default:
			return nil, false
		}
	case string, bool, nil:
		return typed, true
	case json.Number:
		// Re-marshal only canonical JSON numbers. This prevents exponent and
		// implementation-specific non-finite spellings from entering a
		// fingerprint or PostgreSQL JSONB value.
		text := typed.String()
		if !validCanonicalJSONNumber(text) {
			return nil, false
		}
		return typed, true
	default:
		return nil, false
	}
}

func validCanonicalJSONNumber(value string) bool {
	if value == "" ||
		strings.ContainsAny(value, "eE+") ||
		value[0] == '-' ||
		strings.HasPrefix(value, "0") && len(value) > 1 && value[1] != '.' {
		return false
	}
	point := false
	for index, character := range []byte(value) {
		switch {
		case character >= '0' && character <= '9':
		case character == '.' && !point && index > 0 && index < len(value)-1:
			point = true
		default:
			return false
		}
	}
	return true
}
