package tron

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestUSDTAtomicAmountUsesExactSixDecimalPlaces(t *testing.T) {
	tests := map[string]struct {
		hex  string
		want string
	}{
		"one atomic": {
			hex:  strings.Repeat("00", 31) + "01",
			want: "0.000001",
		},
		"below one token": {
			hex:  strings.Repeat("00", 29) + "0f423f",
			want: "0.999999",
		},
		"one token": {
			hex:  strings.Repeat("00", 29) + "0f4240",
			want: "1.000000",
		},
		"invoice suffix": {
			hex:  strings.Repeat("00", 28) + "07bfaafc",
			want: "130.001660",
		},
		"uint256 maximum": {
			hex:  strings.Repeat("ff", Uint256Length),
			want: "115792089237316195423570985008687907853269984665640564039457584007913129.639935",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			raw, err := hex.DecodeString(test.hex)
			if err != nil {
				t.Fatalf("fixture decode error = %v", err)
			}
			amount, err := ParseUSDTAtomicAmount(raw)
			if err != nil {
				t.Fatalf("ParseUSDTAtomicAmount() error = %v", err)
			}
			if got := amount.DecimalString(); got != test.want {
				t.Fatalf("DecimalString() = %q, want %q", got, test.want)
			}
			if amount.AtomicString() == "" ||
				amount.Bytes() == [Uint256Length]byte{} {
				t.Fatal("valid amount has empty projection")
			}
			formatted, err := FormatUSDTAtomicAmount(raw)
			if err != nil || formatted != test.want {
				t.Fatalf(
					"FormatUSDTAtomicAmount() = %q, %v",
					formatted,
					err,
				)
			}
		})
	}
}

func TestUSDTAtomicAmountRejectsZeroAndNonUint256Lengths(t *testing.T) {
	for _, size := range []int{0, Uint256Length - 1, Uint256Length + 1, 1024} {
		_, err := ParseUSDTAtomicAmount(make([]byte, size))
		if !errors.Is(err, ErrInvalidAtomicAmount) {
			t.Fatalf("ParseUSDTAtomicAmount(%d) error = %v", size, err)
		}
	}
	if _, err := ParseUSDTAtomicAmount(
		make([]byte, Uint256Length),
	); !errors.Is(err, ErrInvalidAtomicAmount) {
		t.Fatalf("zero amount error = %v", err)
	}
	if formatted, err := FormatUSDTAtomicAmount(
		make([]byte, Uint256Length),
	); formatted != "" || !errors.Is(err, ErrInvalidAtomicAmount) {
		t.Fatalf("zero format result = %q, %v", formatted, err)
	}
	if (USDTAtomicAmount{}).Valid() ||
		(USDTAtomicAmount{}).AtomicString() != "" ||
		(USDTAtomicAmount{}).DecimalString() != "" {
		t.Fatal("zero amount was projected as a payable amount")
	}
}

func TestDecodeOfficialUSDTTransfer(t *testing.T) {
	contract, topics, data := validTransferLogFixture()
	originalFromLast := topics[1][31]
	event, err := DecodeOfficialUSDTTransfer(contract, topics, data)
	if err != nil {
		t.Fatalf("DecodeOfficialUSDTTransfer() error = %v", err)
	}
	if !event.Valid() ||
		event.Contract() != OfficialUSDTContractPayload() ||
		event.From()[0] != mainnetAddressPrefix ||
		event.From()[20] != originalFromLast ||
		event.To() != OfficialUSDTContractPayload() ||
		event.Amount().DecimalString() != "130.000700" {
		t.Fatalf("decoded event is incorrect: %+v", event)
	}

	// Decoder output must not alias untrusted provider buffers.
	topics[1][31] ^= 0xff
	data[31] ^= 0xff
	if event.From()[20] != originalFromLast ||
		event.Amount().DecimalString() != "130.000700" {
		t.Fatal("decoded event aliases provider input")
	}
}

func TestDecodeOfficialUSDTTransferRejectsWrongContractTopicAndData(
	t *testing.T,
) {
	validContract, validTopics, validData := validTransferLogFixture()
	wrongContract := validContract
	wrongContract[20] ^= 1

	tests := map[string]struct {
		contract [MainnetPayloadLength]byte
		topics   [][]byte
		data     []byte
		want     error
	}{
		"wrong contract": {
			contract: wrongContract,
			topics:   validTopics,
			data:     validData,
			want:     ErrInvalidContractAddress,
		},
		"too few topics": {
			contract: validContract,
			topics:   validTopics[:2],
			data:     validData,
			want:     ErrInvalidTransferTopic,
		},
		"too many topics": {
			contract: validContract,
			topics: append(
				cloneTopics(validTopics),
				make([]byte, TRC20TopicLength),
			),
			data: validData,
			want: ErrInvalidTransferTopic,
		},
		"short signature": {
			contract: validContract,
			topics: append(
				[][]byte{make([]byte, TRC20TopicLength-1)},
				validTopics[1:]...,
			),
			data: validData,
			want: ErrInvalidTransferTopic,
		},
		"wrong signature": {
			contract: validContract,
			topics: func() [][]byte {
				result := cloneTopics(validTopics)
				result[0][31] ^= 1
				return result
			}(),
			data: validData,
			want: ErrInvalidTransferTopic,
		},
		"bad from padding": {
			contract: validContract,
			topics: func() [][]byte {
				result := cloneTopics(validTopics)
				result[1][0] = 1
				return result
			}(),
			data: validData,
			want: ErrInvalidIndexedAddress,
		},
		"short to address": {
			contract: validContract,
			topics: func() [][]byte {
				result := cloneTopics(validTopics)
				result[2] = result[2][:TRC20TopicLength-1]
				return result
			}(),
			data: validData,
			want: ErrInvalidIndexedAddress,
		},
		"short data": {
			contract: validContract,
			topics:   validTopics,
			data:     validData[:Uint256Length-1],
			want:     ErrInvalidTransferData,
		},
		"long data": {
			contract: validContract,
			topics:   validTopics,
			data:     append(append([]byte(nil), validData...), 0),
			want:     ErrInvalidTransferData,
		},
		"zero data": {
			contract: validContract,
			topics:   validTopics,
			data:     make([]byte, Uint256Length),
			want:     ErrInvalidTransferData,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			event, err := DecodeOfficialUSDTTransfer(
				test.contract,
				test.topics,
				test.data,
			)
			if !errors.Is(err, test.want) || event.Valid() {
				t.Fatalf("event = %+v, error = %v, want %v", event, err, test.want)
			}
		})
	}
}

func TestParseTRC20IndexedAddressStrictlyChecksABIPadding(t *testing.T) {
	_, topics, _ := validTransferLogFixture()
	address, err := ParseTRC20IndexedAddress(topics[2])
	if err != nil {
		t.Fatalf("ParseTRC20IndexedAddress() error = %v", err)
	}
	if address != OfficialUSDTContractPayload() {
		t.Fatalf("address = %x", address)
	}

	for _, topic := range [][]byte{
		nil,
		make([]byte, TRC20TopicLength-1),
		make([]byte, TRC20TopicLength+1),
		func() []byte {
			value := append([]byte(nil), topics[2]...)
			value[11] = 1
			return value
		}(),
	} {
		if _, err := ParseTRC20IndexedAddress(topic); !errors.Is(
			err,
			ErrInvalidIndexedAddress,
		) {
			t.Fatalf("invalid indexed address error = %v", err)
		}
	}
}

func TestDecodeOfficialUSDTTransferHexRequiresCanonicalFixedWidth(
	t *testing.T,
) {
	_, topics, data := validTransferLogFixture()
	topicsHex := make([]string, len(topics))
	for index, topic := range topics {
		topicsHex[index] = hex.EncodeToString(topic)
	}
	dataHex := hex.EncodeToString(data)

	event, err := DecodeOfficialUSDTTransferHex(
		OfficialUSDTContractCanonicalHex,
		topicsHex,
		dataHex,
	)
	if err != nil || !event.Valid() {
		t.Fatalf("valid hex event = %+v, %v", event, err)
	}

	tests := map[string]struct {
		contract string
		topics   []string
		data     string
		want     error
	}{
		"contract prefix": {
			contract: "0x" + OfficialUSDTContractCanonicalHex,
			topics:   topicsHex,
			data:     dataHex,
			want:     ErrInvalidContractAddress,
		},
		"contract uppercase": {
			contract: strings.ToUpper(OfficialUSDTContractCanonicalHex),
			topics:   topicsHex,
			data:     dataHex,
			want:     ErrInvalidContractAddress,
		},
		"wrong official contract": {
			contract: OfficialUSDTContractCanonicalHex[:40] + "00",
			topics:   topicsHex,
			data:     dataHex,
			want:     ErrInvalidContractAddress,
		},
		"topic uppercase": {
			contract: OfficialUSDTContractCanonicalHex,
			topics: append(
				[]string{strings.ToUpper(topicsHex[0])},
				topicsHex[1:]...,
			),
			data: dataHex,
			want: ErrInvalidTransferTopic,
		},
		"topic overflow": {
			contract: OfficialUSDTContractCanonicalHex,
			topics: append(
				[]string{topicsHex[0] + "00"},
				topicsHex[1:]...,
			),
			data: dataHex,
			want: ErrInvalidTransferTopic,
		},
		"topic count overflow": {
			contract: OfficialUSDTContractCanonicalHex,
			topics: append(
				append([]string(nil), topicsHex...),
				strings.Repeat("0", TRC20TopicLength*2),
			),
			data: dataHex,
			want: ErrInvalidTransferTopic,
		},
		"data prefix": {
			contract: OfficialUSDTContractCanonicalHex,
			topics:   topicsHex,
			data:     "0x" + dataHex,
			want:     ErrInvalidTransferData,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			event, err := DecodeOfficialUSDTTransferHex(
				test.contract,
				test.topics,
				test.data,
			)
			if !errors.Is(err, test.want) || event.Valid() {
				t.Fatalf("event = %+v, error = %v, want %v", event, err, test.want)
			}
		})
	}
}

func validTransferLogFixture() (
	[MainnetPayloadLength]byte,
	[][]byte,
	[]byte,
) {
	fromAccount := [20]byte{
		0x88, 0x40, 0xe6, 0xc5, 0x5b, 0x9a, 0xb9, 0x48, 0xa8, 0x77,
		0x3d, 0x2e, 0x7c, 0x4c, 0xa9, 0xc8, 0x4f, 0x2d, 0x4b, 0x77,
	}
	to := OfficialUSDTContractPayload()
	signature := TRC20TransferTopic()
	topics := [][]byte{
		append([]byte(nil), signature[:]...),
		make([]byte, TRC20TopicLength),
		make([]byte, TRC20TopicLength),
	}
	copy(topics[1][TRC20TopicLength-20:], fromAccount[:])
	copy(topics[2][TRC20TopicLength-20:], to[1:])

	data := make([]byte, Uint256Length)
	data[28] = 0x07
	data[29] = 0xbf
	data[30] = 0xa7
	data[31] = 0x3c
	return OfficialUSDTContractPayload(), topics, data
}

func cloneTopics(value [][]byte) [][]byte {
	result := make([][]byte, len(value))
	for index, topic := range value {
		result[index] = append([]byte(nil), topic...)
	}
	return result
}
