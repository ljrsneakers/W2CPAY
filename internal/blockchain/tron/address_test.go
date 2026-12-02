package tron

import (
	"encoding/hex"
	"testing"
)

func TestDecodeMainnetAddressOfficialUSDTContract(t *testing.T) {
	payload, ok := DecodeMainnetAddress(
		"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
	)
	if !ok {
		t.Fatal("official TRON USDT contract did not validate")
	}
	if got := hex.EncodeToString(payload[:]); got !=
		"41a614f803b6fd780986a42c78ec9c7f77e6ded13c" {
		t.Fatalf("canonical payload = %s", got)
	}
	if !ValidMainnetAddress(
		"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
	) {
		t.Fatal("ValidMainnetAddress rejected official contract")
	}
}

func TestEncodeMainnetAddressRoundTrip(t *testing.T) {
	addresses := []string{
		OfficialUSDTContractAddress,
		"T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
		"TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
	}
	for _, address := range addresses {
		t.Run(address, func(t *testing.T) {
			payload, ok := DecodeMainnetAddress(address)
			if !ok {
				t.Fatal("fixture address did not decode")
			}
			encoded, ok := EncodeMainnetAddress(payload)
			if !ok || encoded != address {
				t.Fatalf(
					"EncodeMainnetAddress(%x) = %q, %v",
					payload,
					encoded,
					ok,
				)
			}
		})
	}
}

func TestEncodeMainnetAddressRejectsWrongNetwork(t *testing.T) {
	payload := OfficialUSDTContractPayload()
	payload[0] = 0
	address, ok := EncodeMainnetAddress(payload)
	if ok || address != "" {
		t.Fatalf("EncodeMainnetAddress(wrong network) = %q, %v", address, ok)
	}
}

func TestDecodeMainnetAddressRejectsInvalidInputs(t *testing.T) {
	tests := map[string]string{
		"empty":          "",
		"short":          "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6",
		"invalid base58": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj60",
		"bad checksum":   "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u",
		"bitcoin":        "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
	}
	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			payload, ok := DecodeMainnetAddress(value)
			if ok || payload != [MainnetPayloadLength]byte{} {
				t.Fatalf("DecodeMainnetAddress(%q) = %x, %v", value, payload, ok)
			}
			if ValidMainnetAddress(value) {
				t.Fatalf("ValidMainnetAddress(%q) = true", value)
			}
		})
	}
}

func TestValidPaymentAddressRejectsZeroAccount(t *testing.T) {
	const zeroAccount = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
	if !ValidMainnetAddress(zeroAccount) {
		t.Fatal("zero account must remain representable by protocol parsers")
	}
	if ValidPaymentAddress(zeroAccount) {
		t.Fatal("zero account was accepted as a collection address")
	}
	if ValidPaymentAddress(OfficialUSDTContractAddress) {
		t.Fatal("official token contract was accepted as a collection address")
	}
	if !ValidPaymentAddress("TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7") {
		t.Fatal("ordinary non-zero Mainnet address was rejected")
	}
}
