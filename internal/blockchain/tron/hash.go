package tron

import (
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	TransactionIDLength = 32
	BlockHashLength     = 32
	canonicalHashLength = 64
)

var (
	ErrInvalidTransactionID = errors.New("invalid TRON transaction ID")
	ErrInvalidBlockHash     = errors.New("invalid TRON block hash")
)

type TransactionID [TransactionIDLength]byte

func ParseTransactionID(value string) (TransactionID, error) {
	decoded, err := decodeCanonicalHash(value, ErrInvalidTransactionID)
	if err != nil {
		return TransactionID{}, err
	}
	return TransactionID(decoded), nil
}

func TransactionIDFromBytes(value []byte) (TransactionID, error) {
	decoded, err := copyHash(value, ErrInvalidTransactionID)
	if err != nil {
		return TransactionID{}, err
	}
	return TransactionID(decoded), nil
}

func (identifier TransactionID) Valid() bool {
	return nonzeroHash([TransactionIDLength]byte(identifier))
}

func (identifier TransactionID) String() string {
	if !identifier.Valid() {
		return ""
	}
	return hex.EncodeToString(identifier[:])
}

func (identifier TransactionID) Bytes() [TransactionIDLength]byte {
	return [TransactionIDLength]byte(identifier)
}

type BlockHash [BlockHashLength]byte

func ParseBlockHash(value string) (BlockHash, error) {
	decoded, err := decodeCanonicalHash(value, ErrInvalidBlockHash)
	if err != nil {
		return BlockHash{}, err
	}
	return BlockHash(decoded), nil
}

func BlockHashFromBytes(value []byte) (BlockHash, error) {
	decoded, err := copyHash(value, ErrInvalidBlockHash)
	if err != nil {
		return BlockHash{}, err
	}
	return BlockHash(decoded), nil
}

func (hash BlockHash) Valid() bool {
	return nonzeroHash([BlockHashLength]byte(hash))
}

func (hash BlockHash) String() string {
	if !hash.Valid() {
		return ""
	}
	return hex.EncodeToString(hash[:])
}

func (hash BlockHash) Bytes() [BlockHashLength]byte {
	return [BlockHashLength]byte(hash)
}

func decodeCanonicalHash(
	value string,
	classification error,
) ([TransactionIDLength]byte, error) {
	var result [TransactionIDLength]byte
	if len(value) != canonicalHashLength {
		return result, fmt.Errorf(
			"%w: expected %d lowercase hexadecimal characters",
			classification,
			canonicalHashLength,
		)
	}
	for _, character := range []byte(value) {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return result, fmt.Errorf(
				"%w: value is not canonical lowercase hexadecimal",
				classification,
			)
		}
	}
	if _, err := hex.Decode(result[:], []byte(value)); err != nil {
		return [TransactionIDLength]byte{}, fmt.Errorf(
			"%w: malformed hexadecimal",
			classification,
		)
	}
	if !nonzeroHash(result) {
		return [TransactionIDLength]byte{}, fmt.Errorf(
			"%w: zero value is not a protocol hash",
			classification,
		)
	}
	return result, nil
}

func copyHash(
	value []byte,
	classification error,
) ([TransactionIDLength]byte, error) {
	var result [TransactionIDLength]byte
	if len(value) != len(result) {
		return result, fmt.Errorf(
			"%w: expected exactly %d bytes",
			classification,
			len(result),
		)
	}
	copy(result[:], value)
	if !nonzeroHash(result) {
		return [TransactionIDLength]byte{}, fmt.Errorf(
			"%w: zero value is not a protocol hash",
			classification,
		)
	}
	return result, nil
}

func nonzeroHash(value [TransactionIDLength]byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined != 0
}
