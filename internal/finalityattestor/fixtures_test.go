package finalityattestor

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

var fixtureNow = time.Date(
	2026,
	time.July,
	30,
	12,
	0,
	0,
	0,
	time.UTC,
)

func validClaim(t *testing.T) Claim {
	t.Helper()
	blockNumber := uint64(80_000_000)
	blockHash := fixtureBlockHash(t, blockNumber, 0x42)
	from := fixtureAddress(0x11)
	to := fixtureAddress(0x22)
	amount := make([]byte, tron.Uint256Length)
	amount[len(amount)-1] = 100
	parsedAmount, err := tron.ParseUSDTAtomicAmount(amount)
	if err != nil {
		t.Fatal(err)
	}
	return Claim{
		BlockchainTransactionID: "018f47d2-4c5e-7a4b-8c6d-123456789101",
		ProviderGroupID:         "018f47d2-4c5e-7a4b-8c6d-123456789102",
		ProviderGroupVersion:    1,
		TrustDomain:             "provider-a.example",
		ProviderID:              "018f47d2-4c5e-7a4b-8c6d-123456789103",
		ProviderVersion:         1,
		EndpointID:              "018f47d2-4c5e-7a4b-8c6d-123456789104",
		EndpointVersion:         1,
		EndpointURL:             "https://provider-a.example/",
		ConnectTimeout:          500 * time.Millisecond,
		RequestTimeout:          2 * time.Second,
		MaxResponseBytes:        1 << 20,
		MaxRedirects:            0,
		AuthScheme:              "NONE",
		PolicyVersion:           1,
		AttestationMaxAge:       5 * time.Minute,
		MaxFutureSkew:           30 * time.Second,
		NotFoundMarginBlocks:    0,
		Network:                 tron.MainnetNetwork,
		ChainID:                 tron.MainnetChainID,
		ExpectedNetworkIdentity: tron.MainnetCheckpointIdentity,
		TxID:                    fmt.Sprintf("%064x", 12345),
		EventIndex:              0,
		BlockNumber:             int64(blockNumber),
		BlockHash:               blockHash.String(),
		BlockTimestamp:          fixtureNow.Add(-time.Minute),
		TokenContract:           tron.OfficialUSDTContractAddress,
		TokenContractCanonical:  append([]byte(nil), officialContractBytes()...),
		FromAddressCanonical:    append([]byte(nil), from[:]...),
		ToAddressCanonical:      append([]byte(nil), to[:]...),
		AmountAtomic:            parsedAmount.AtomicString(),
		LeaseOwner:              "018f47d2-4c5e-4a4b-8c6d-123456789105",
		LeaseGeneration:         1,
		LeaseExpiresAt:          fixtureNow.Add(time.Minute),
	}
}

func validEvidence(t *testing.T, claim Claim) Evidence {
	t.Helper()
	blockNumber := claim.BlockNumber
	blockHash := claim.BlockHash
	blockTimestamp := claim.BlockTimestamp
	headNumber := blockNumber + 10
	headHash := fixtureBlockHash(t, uint64(headNumber), 0x71).String()
	success := true
	contract := claim.TokenContract
	amount := claim.AmountAtomic
	receiptDigest := sha256.Sum256([]byte("receipt"))
	rawDigest := sha256.Sum256([]byte("raw response set"))
	evidence := Evidence{
		ExternalAttestationID:   "attestation-1",
		ObservationResult:       "PRESENT",
		NetworkIdentity:         claim.ExpectedNetworkIdentity,
		ProviderHeadNumber:      headNumber,
		ProviderHeadHash:        headHash,
		SolidifiedHeadNumber:    headNumber,
		SolidifiedHeadHash:      headHash,
		TransactionBlockNumber:  &blockNumber,
		TransactionBlockHash:    &blockHash,
		BlockTimestamp:          &blockTimestamp,
		TxID:                    claim.TxID,
		EventIndex:              claim.EventIndex,
		ReceiptSuccess:          &success,
		TransferTopic:           append([]byte(nil), transferTopicBytes()...),
		TokenContract:           &contract,
		TokenContractCanonical:  append([]byte(nil), officialContractBytes()...),
		FromAddressCanonical:    append([]byte(nil), claim.FromAddressCanonical...),
		ToAddressCanonical:      append([]byte(nil), claim.ToAddressCanonical...),
		AmountAtomic:            &amount,
		ReceiptDigestSHA256:     append([]byte(nil), receiptDigest[:]...),
		RawResponseDigestSHA256: append([]byte(nil), rawDigest[:]...),
		ObservedAt:              fixtureNow,
	}
	if !evidence.validFor(claim) {
		t.Fatal("test evidence is invalid")
	}
	return evidence
}

func fixtureRPCFinalityEvidence(
	t *testing.T,
	claim Claim,
	observedAt time.Time,
	amountByte byte,
) fakeVerifiedTRONEvidence {
	t.Helper()
	transactionID, err := tron.ParseTransactionID(claim.TxID)
	if err != nil {
		t.Fatal(err)
	}
	blockHash, err := tron.ParseBlockHash(claim.BlockHash)
	if err != nil {
		t.Fatal(err)
	}
	block, err := tron.NewBlockReference(
		uint64(claim.BlockNumber),
		blockHash,
	)
	if err != nil {
		t.Fatal(err)
	}
	headNumber := uint64(claim.BlockNumber + 10)
	head, err := tron.NewBlockReference(
		headNumber,
		fixtureBlockHash(t, headNumber, 0x77),
	)
	if err != nil {
		t.Fatal(err)
	}
	amountBytes := make([]byte, tron.Uint256Length)
	amountBytes[len(amountBytes)-1] = amountByte
	topics := [][]byte{
		append([]byte(nil), transferTopicBytes()...),
		fixtureAddressTopic(claim.FromAddressCanonical),
		fixtureAddressTopic(claim.ToAddressCanonical),
	}
	transfer, err := tron.DecodeOfficialUSDTTransfer(
		tron.OfficialUSDTContractPayload(),
		topics,
		amountBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := tron.NewSuccessfulTransferReceipt(
		transactionID,
		uint32(claim.EventIndex),
		block,
		claim.BlockTimestamp,
		tron.ReceiptExecutionSuccess,
		transfer,
	)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := tron.NewSolidifiedFinalityObservation(
		claim.TrustDomain,
		observedAt,
		head,
		receipt,
	)
	if err != nil {
		t.Fatal(err)
	}
	return fakeVerifiedTRONEvidence{
		observation: observation,
		network:     sha256.Sum256([]byte("network response")),
		head:        sha256.Sum256([]byte("head response")),
		block:       sha256.Sum256([]byte("block response")),
		receipt:     sha256.Sum256([]byte("receipt response")),
	}
}

type fakeVerifiedTRONEvidence struct {
	observation tron.FinalityObservation
	network     [sha256.Size]byte
	head        [sha256.Size]byte
	block       [sha256.Size]byte
	receipt     [sha256.Size]byte
}

func (evidence fakeVerifiedTRONEvidence) Valid() bool {
	return evidence.observation.Valid() &&
		nonzeroBytes(evidence.network[:]) &&
		nonzeroBytes(evidence.head[:]) &&
		nonzeroBytes(evidence.block[:]) &&
		nonzeroBytes(evidence.receipt[:])
}

func (evidence fakeVerifiedTRONEvidence) Observation() tron.FinalityObservation {
	return evidence.observation
}

func (fakeVerifiedTRONEvidence) NetworkIdentity() string {
	return tron.MainnetCheckpointIdentity
}

func (evidence fakeVerifiedTRONEvidence) NetworkResponseHash() [sha256.Size]byte {
	return evidence.network
}

func (evidence fakeVerifiedTRONEvidence) HeadResponseHash() [sha256.Size]byte {
	return evidence.head
}

func (evidence fakeVerifiedTRONEvidence) BlockResponseHash() [sha256.Size]byte {
	return evidence.block
}

func (evidence fakeVerifiedTRONEvidence) ReceiptResponseHash() [sha256.Size]byte {
	return evidence.receipt
}

func fixtureBlockHash(
	t *testing.T,
	number uint64,
	fill byte,
) tron.BlockHash {
	t.Helper()
	raw := make([]byte, tron.BlockHashLength)
	binary.BigEndian.PutUint64(raw[:8], number)
	for index := 8; index < len(raw); index++ {
		raw[index] = fill
	}
	hash, err := tron.BlockHashFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func fixtureAddress(fill byte) [21]byte {
	var result [21]byte
	result[0] = 0x41
	for index := 1; index < len(result); index++ {
		result[index] = fill
	}
	return result
}

func fixtureAddressTopic(address []byte) []byte {
	result := make([]byte, tron.TRC20TopicLength)
	copy(result[len(result)-20:], address[1:])
	return result
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}
