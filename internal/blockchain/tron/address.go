// Package tron contains TRON protocol primitives shared by wallet admission,
// checkout, and the future chain watcher.
package tron

import (
	"crypto/sha256"
	"crypto/subtle"
	"strings"
)

const (
	MainnetAddressTextLength = 34
	MainnetPayloadLength     = 21
	base58CheckLength        = 25
	mainnetAddressPrefix     = byte(0x41)
	base58Alphabet           = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// DecodeMainnetAddress validates a TRON Base58Check address and returns its
// canonical 21-byte payload (0x41 network byte plus 20 account bytes).
func DecodeMainnetAddress(
	address string,
) ([MainnetPayloadLength]byte, bool) {
	var payload [MainnetPayloadLength]byte
	if len(address) != MainnetAddressTextLength {
		return payload, false
	}

	var decoded [base58CheckLength]byte
	for index := 0; index < len(address); index++ {
		digit := strings.IndexByte(base58Alphabet, address[index])
		if digit < 0 {
			return payload, false
		}
		carry := digit
		for output := len(decoded) - 1; output >= 0; output-- {
			carry += int(decoded[output]) * 58
			decoded[output] = byte(carry)
			carry >>= 8
		}
		if carry != 0 {
			wipe(decoded[:])
			return payload, false
		}
	}
	if decoded[0] != mainnetAddressPrefix {
		wipe(decoded[:])
		return payload, false
	}

	first := sha256.Sum256(decoded[:MainnetPayloadLength])
	second := sha256.Sum256(first[:])
	checksumValid := subtle.ConstantTimeCompare(
		decoded[MainnetPayloadLength:],
		second[:base58CheckLength-MainnetPayloadLength],
	) == 1
	wipe(first[:])
	wipe(second[:])
	if !checksumValid {
		wipe(decoded[:])
		return payload, false
	}
	copy(payload[:], decoded[:MainnetPayloadLength])
	wipe(decoded[:])
	return payload, true
}

// EncodeMainnetAddress converts one already-canonical 21-byte Mainnet payload
// into its checksummed Base58 representation. It never accepts another TRON
// network prefix.
func EncodeMainnetAddress(
	payload [MainnetPayloadLength]byte,
) (string, bool) {
	if !validCanonicalMainnetPayload(payload) {
		return "", false
	}

	var checked [base58CheckLength]byte
	copy(checked[:MainnetPayloadLength], payload[:])
	first := sha256.Sum256(payload[:])
	second := sha256.Sum256(first[:])
	copy(
		checked[MainnetPayloadLength:],
		second[:base58CheckLength-MainnetPayloadLength],
	)
	wipe(first[:])
	wipe(second[:])

	// Repeated base conversion over the fixed-width input avoids big.Int and
	// keeps all intermediate storage bounded.
	var reversed [MainnetAddressTextLength + 1]byte
	reversedLength := 0
	firstNonzero := 0
	for firstNonzero < len(checked) {
		remainder := 0
		for index := firstNonzero; index < len(checked); index++ {
			accumulator := remainder*256 + int(checked[index])
			checked[index] = byte(accumulator / 58)
			remainder = accumulator % 58
		}
		if reversedLength >= len(reversed) {
			wipe(checked[:])
			wipe(reversed[:])
			return "", false
		}
		reversed[reversedLength] = base58Alphabet[remainder]
		reversedLength++
		for firstNonzero < len(checked) &&
			checked[firstNonzero] == 0 {
			firstNonzero++
		}
	}
	wipe(checked[:])

	if reversedLength != MainnetAddressTextLength {
		wipe(reversed[:])
		return "", false
	}
	var encoded [MainnetAddressTextLength]byte
	for index := range encoded {
		encoded[index] = reversed[reversedLength-1-index]
	}
	wipe(reversed[:])
	result := string(encoded[:])
	decoded, ok := DecodeMainnetAddress(result)
	if !ok || decoded != payload {
		wipe(encoded[:])
		return "", false
	}
	wipe(encoded[:])
	return result, true
}

// ValidMainnetAddress reports whether address is a canonical TRON Mainnet
// Base58Check account address.
func ValidMainnetAddress(address string) bool {
	_, ok := DecodeMainnetAddress(address)
	return ok
}

// ValidPaymentAddress applies the stricter wallet-admission rule used for
// merchant collection addresses. Protocol parsers may still need to represent
// the all-zero account in mint/burn logs, but it can never receive a payable
// invoice.
func ValidPaymentAddress(address string) bool {
	payload, ok := DecodeMainnetAddress(address)
	if !ok {
		return false
	}
	var accountBytes byte
	for _, value := range payload[1:] {
		accountBytes |= value
	}
	return accountBytes != 0 && payload != OfficialUSDTContractPayload()
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
