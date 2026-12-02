package tron

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

const (
	TRC20TopicLength        = 32
	TRC20TransferTopicCount = 3
	TRC20TransferTopicHex   = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
	Uint256Length           = 32
)

var (
	ErrInvalidTransferTopic  = errors.New("invalid TRC20 Transfer topic")
	ErrInvalidTransferData   = errors.New("invalid TRC20 Transfer data")
	ErrInvalidIndexedAddress = errors.New(
		"invalid TRC20 indexed address",
	)
	ErrInvalidAtomicAmount = errors.New("invalid TRC20 atomic amount")
)

type USDTAtomicAmount struct {
	value [Uint256Length]byte
}

func ParseUSDTAtomicAmount(value []byte) (USDTAtomicAmount, error) {
	var amount USDTAtomicAmount
	if len(value) != Uint256Length {
		return amount, fmt.Errorf(
			"%w: expected exactly %d bytes",
			ErrInvalidAtomicAmount,
			Uint256Length,
		)
	}
	copy(amount.value[:], value)
	if !amount.Valid() {
		return USDTAtomicAmount{}, fmt.Errorf(
			"%w: zero-value transfers are not payable events",
			ErrInvalidAtomicAmount,
		)
	}
	return amount, nil
}

func (amount USDTAtomicAmount) Valid() bool {
	var combined byte
	for _, value := range amount.value {
		combined |= value
	}
	return combined != 0
}

func (amount USDTAtomicAmount) Bytes() [Uint256Length]byte {
	return amount.value
}

func (amount USDTAtomicAmount) AtomicString() string {
	if !amount.Valid() {
		return ""
	}
	return new(big.Int).SetBytes(amount.value[:]).String()
}

// DecimalString emits the canonical fixed-scale V1 USDT representation.
// It never converts through float32 or float64.
func (amount USDTAtomicAmount) DecimalString() string {
	if !amount.Valid() {
		return ""
	}
	digits := amount.AtomicString()
	scale := int(USDTDecimals)
	if len(digits) <= scale {
		zeros := make([]byte, scale-len(digits)+1)
		for index := range zeros {
			zeros[index] = '0'
		}
		digits = string(zeros) + digits
	}
	point := len(digits) - scale
	return digits[:point] + "." + digits[point:]
}

func FormatUSDTAtomicAmount(value []byte) (string, error) {
	amount, err := ParseUSDTAtomicAmount(value)
	if err != nil {
		return "", err
	}
	return amount.DecimalString(), nil
}

type TransferEvent struct {
	contract [MainnetPayloadLength]byte
	from     [MainnetPayloadLength]byte
	to       [MainnetPayloadLength]byte
	amount   USDTAtomicAmount
}

func (event TransferEvent) Valid() bool {
	return IsOfficialUSDTContract(event.contract) &&
		validCanonicalMainnetPayload(event.from) &&
		validCanonicalMainnetPayload(event.to) &&
		event.amount.Valid()
}

func (event TransferEvent) Contract() [MainnetPayloadLength]byte {
	return event.contract
}

func (event TransferEvent) From() [MainnetPayloadLength]byte {
	return event.from
}

func (event TransferEvent) To() [MainnetPayloadLength]byte {
	return event.to
}

func (event TransferEvent) Amount() USDTAtomicAmount {
	return event.amount
}

func TRC20TransferTopic() [TRC20TopicLength]byte {
	return [TRC20TopicLength]byte{
		0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b,
		0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
		0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16,
		0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
	}
}

// DecodeOfficialUSDTTransfer strictly decodes one successful receipt log.
// The caller must separately prove receipt success and stable log ordinal.
func DecodeOfficialUSDTTransfer(
	contract [MainnetPayloadLength]byte,
	topics [][]byte,
	data []byte,
) (TransferEvent, error) {
	if !IsOfficialUSDTContract(contract) {
		return TransferEvent{}, ErrInvalidContractAddress
	}
	if len(topics) != TRC20TransferTopicCount {
		return TransferEvent{}, fmt.Errorf(
			"%w: expected exactly %d topics",
			ErrInvalidTransferTopic,
			TRC20TransferTopicCount,
		)
	}
	if len(topics[0]) != TRC20TopicLength {
		return TransferEvent{}, fmt.Errorf(
			"%w: signature must be exactly %d bytes",
			ErrInvalidTransferTopic,
			TRC20TopicLength,
		)
	}
	expectedTopic := TRC20TransferTopic()
	if !equalFixedBytes(topics[0], expectedTopic[:]) {
		return TransferEvent{}, fmt.Errorf(
			"%w: signature mismatch",
			ErrInvalidTransferTopic,
		)
	}

	from, err := ParseTRC20IndexedAddress(topics[1])
	if err != nil {
		return TransferEvent{}, err
	}
	to, err := ParseTRC20IndexedAddress(topics[2])
	if err != nil {
		return TransferEvent{}, err
	}
	if len(data) != Uint256Length {
		return TransferEvent{}, fmt.Errorf(
			"%w: amount must be exactly %d bytes",
			ErrInvalidTransferData,
			Uint256Length,
		)
	}
	amount, err := ParseUSDTAtomicAmount(data)
	if err != nil {
		return TransferEvent{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidTransferData,
			err,
		)
	}

	event := TransferEvent{
		contract: contract,
		from:     from,
		to:       to,
		amount:   amount,
	}
	if !event.Valid() {
		return TransferEvent{}, ErrInvalidTransferData
	}
	return event, nil
}

// ParseTRC20IndexedAddress converts a 32-byte ABI address topic to TRON's
// canonical 21-byte form. ABI left-padding must be all zero.
func ParseTRC20IndexedAddress(
	topic []byte,
) ([MainnetPayloadLength]byte, error) {
	var address [MainnetPayloadLength]byte
	if len(topic) != TRC20TopicLength {
		return address, fmt.Errorf(
			"%w: expected exactly %d bytes",
			ErrInvalidIndexedAddress,
			TRC20TopicLength,
		)
	}
	for _, value := range topic[:TRC20TopicLength-20] {
		if value != 0 {
			return address, fmt.Errorf(
				"%w: non-zero ABI padding",
				ErrInvalidIndexedAddress,
			)
		}
	}
	address[0] = mainnetAddressPrefix
	copy(address[1:], topic[TRC20TopicLength-20:])
	if !validCanonicalMainnetPayload(address) {
		return [MainnetPayloadLength]byte{}, ErrInvalidIndexedAddress
	}
	return address, nil
}

// DecodeOfficialUSDTTransferHex is the strict provider-boundary equivalent of
// DecodeOfficialUSDTTransfer. All hexadecimal inputs must be lowercase,
// unprefixed, and fixed width.
func DecodeOfficialUSDTTransferHex(
	contractHex string,
	topicsHex []string,
	dataHex string,
) (TransferEvent, error) {
	if len(topicsHex) != TRC20TransferTopicCount {
		return TransferEvent{}, fmt.Errorf(
			"%w: expected exactly %d topics",
			ErrInvalidTransferTopic,
			TRC20TransferTopicCount,
		)
	}
	contract, err := parseCanonicalMainnetPayloadHex(contractHex)
	if err != nil {
		return TransferEvent{}, err
	}
	topics := make([][]byte, len(topicsHex))
	for index, topic := range topicsHex {
		decoded, decodeErr := decodeCanonicalFixedHex(
			topic,
			TRC20TopicLength,
			ErrInvalidTransferTopic,
		)
		if decodeErr != nil {
			return TransferEvent{}, decodeErr
		}
		topics[index] = decoded
	}
	data, err := decodeCanonicalFixedHex(
		dataHex,
		Uint256Length,
		ErrInvalidTransferData,
	)
	if err != nil {
		return TransferEvent{}, err
	}
	return DecodeOfficialUSDTTransfer(contract, topics, data)
}

func parseCanonicalMainnetPayloadHex(
	value string,
) ([MainnetPayloadLength]byte, error) {
	var result [MainnetPayloadLength]byte
	decoded, err := decodeCanonicalFixedHex(
		value,
		MainnetPayloadLength,
		ErrInvalidContractAddress,
	)
	if err != nil {
		return result, err
	}
	copy(result[:], decoded)
	if !validCanonicalMainnetPayload(result) {
		return [MainnetPayloadLength]byte{}, ErrInvalidContractAddress
	}
	return result, nil
}

func decodeCanonicalFixedHex(
	value string,
	byteLength int,
	classification error,
) ([]byte, error) {
	if len(value) != byteLength*2 {
		return nil, fmt.Errorf(
			"%w: expected exactly %d lowercase hexadecimal characters",
			classification,
			byteLength*2,
		)
	}
	for _, character := range []byte(value) {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return nil, fmt.Errorf(
				"%w: value is not canonical lowercase hexadecimal",
				classification,
			)
		}
	}
	decoded := make([]byte, byteLength)
	if _, err := hex.Decode(decoded, []byte(value)); err != nil {
		return nil, fmt.Errorf("%w: malformed hexadecimal", classification)
	}
	return decoded, nil
}

func validCanonicalMainnetPayload(
	value [MainnetPayloadLength]byte,
) bool {
	return value[0] == mainnetAddressPrefix
}

func equalFixedBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}
