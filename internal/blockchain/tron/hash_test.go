package tron

import (
	"errors"
	"strings"
	"testing"
)

func TestProtocolHashesRequireCanonicalNonzero32Bytes(t *testing.T) {
	transactionText := strings.Repeat("1a", TransactionIDLength)
	transactionID, err := ParseTransactionID(transactionText)
	if err != nil {
		t.Fatalf("ParseTransactionID() error = %v", err)
	}
	if !transactionID.Valid() ||
		transactionID.String() != transactionText ||
		transactionID.Bytes()[0] != 0x1a {
		t.Fatalf("transaction ID round trip = %q", transactionID.String())
	}

	blockText := strings.Repeat("b7", BlockHashLength)
	blockHash, err := ParseBlockHash(blockText)
	if err != nil {
		t.Fatalf("ParseBlockHash() error = %v", err)
	}
	if !blockHash.Valid() ||
		blockHash.String() != blockText ||
		blockHash.Bytes()[31] != 0xb7 {
		t.Fatalf("block hash round trip = %q", blockHash.String())
	}
}

func TestProtocolHashTextRejectsMaliciousForms(t *testing.T) {
	tests := map[string]string{
		"empty":       "",
		"short":       strings.Repeat("1", canonicalHashLength-1),
		"long":        strings.Repeat("1", canonicalHashLength+1),
		"uppercase":   strings.Repeat("AB", TransactionIDLength),
		"prefix":      "0x" + strings.Repeat("1", canonicalHashLength-2),
		"non hex":     strings.Repeat("g", canonicalHashLength),
		"zero":        strings.Repeat("0", canonicalHashLength),
		"unicode":     strings.Repeat("1", canonicalHashLength-2) + "é",
		"leading tab": "\t" + strings.Repeat("1", canonicalHashLength-1),
	}
	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			transactionID, transactionErr := ParseTransactionID(value)
			if !errors.Is(transactionErr, ErrInvalidTransactionID) ||
				transactionID.Valid() {
				t.Fatalf(
					"ParseTransactionID() = %q, %v",
					transactionID.String(),
					transactionErr,
				)
			}
			blockHash, blockErr := ParseBlockHash(value)
			if !errors.Is(blockErr, ErrInvalidBlockHash) ||
				blockHash.Valid() {
				t.Fatalf(
					"ParseBlockHash() = %q, %v",
					blockHash.String(),
					blockErr,
				)
			}
		})
	}
}

func TestProtocolHashBytesRequireExactLengthAndCopyInput(t *testing.T) {
	for _, size := range []int{0, TransactionIDLength - 1, TransactionIDLength + 1} {
		input := make([]byte, size)
		if _, err := TransactionIDFromBytes(input); !errors.Is(
			err,
			ErrInvalidTransactionID,
		) {
			t.Fatalf("TransactionIDFromBytes(%d) error = %v", size, err)
		}
		if _, err := BlockHashFromBytes(input); !errors.Is(
			err,
			ErrInvalidBlockHash,
		) {
			t.Fatalf("BlockHashFromBytes(%d) error = %v", size, err)
		}
	}
	if _, err := TransactionIDFromBytes(
		make([]byte, TransactionIDLength),
	); !errors.Is(err, ErrInvalidTransactionID) {
		t.Fatalf("zero transaction ID error = %v", err)
	}
	if _, err := BlockHashFromBytes(
		make([]byte, BlockHashLength),
	); !errors.Is(err, ErrInvalidBlockHash) {
		t.Fatalf("zero block hash error = %v", err)
	}

	input := make([]byte, TransactionIDLength)
	input[31] = 9
	transactionID, err := TransactionIDFromBytes(input)
	if err != nil {
		t.Fatalf("TransactionIDFromBytes() error = %v", err)
	}
	input[31] = 8
	if transactionID.Bytes()[31] != 9 {
		t.Fatal("transaction ID aliases caller input")
	}

	transactionBytes := transactionID.Bytes()
	blockHash, err := BlockHashFromBytes(transactionBytes[:])
	if err != nil {
		t.Fatalf("BlockHashFromBytes() error = %v", err)
	}
	if blockHash.Bytes() != transactionID.Bytes() {
		t.Fatal("block hash byte round trip changed content")
	}
}

func TestZeroProtocolHashHasNoTextProjection(t *testing.T) {
	if (TransactionID{}).String() != "" ||
		(BlockHash{}).String() != "" ||
		(TransactionID{}).Valid() ||
		(BlockHash{}).Valid() {
		t.Fatal("zero protocol hash was treated as valid")
	}
}
