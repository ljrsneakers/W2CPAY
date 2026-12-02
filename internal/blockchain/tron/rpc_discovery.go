package tron

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

const (
	latestBlockPath              = "/wallet/getblock"
	blockByNumberPath            = "/walletsolidity/getblockbynum"
	transactionCountByBlockPath  = "/walletsolidity/gettransactioncountbyblocknum"
	transactionsByBlockPath      = "/walletsolidity/gettransactioninfobyblocknum"
	maximumRPCTopicsPerEventLog  = 4
	maximumRPCExecutionTextBytes = 64
)

var (
	ErrRPCBlockNotFound = errors.New(
		"TRON block is not present in the provider view",
	)
	ErrRPCDiscoveryLimit = errors.New(
		"TRON discovery response exceeds configured limits",
	)
	ErrRPCBlockChanged = errors.New(
		"TRON block changed while discovery was in progress",
	)
)

// RPCDiscoveryHead is a fully validated FullNode or SolidityNode head. No raw
// provider response is exposed; stable SHA-256 evidence is retained for audit.
type RPCDiscoveryHead struct {
	block               BlockReference
	parentHash          BlockHash
	blockTimestamp      time.Time
	networkResponseHash [sha256.Size]byte
	headResponseHash    [sha256.Size]byte
	headerResponseHash  [sha256.Size]byte
}

func (head RPCDiscoveryHead) Valid() bool {
	return head.block.Valid() &&
		validDiscoveryParent(head.block, head.parentHash) &&
		validTRONBlockTimestamp(head.blockTimestamp) &&
		nonzeroDigest(head.networkResponseHash) &&
		nonzeroDigest(head.headResponseHash) &&
		nonzeroDigest(head.headerResponseHash)
}

func (head RPCDiscoveryHead) Block() BlockReference {
	return head.block
}

func (head RPCDiscoveryHead) ParentHash() BlockHash {
	return head.parentHash
}

func (head RPCDiscoveryHead) BlockTimestamp() time.Time {
	return head.blockTimestamp
}

func (head RPCDiscoveryHead) NetworkIdentity() string {
	if !head.Valid() {
		return ""
	}
	return MainnetCheckpointIdentity
}

func (head RPCDiscoveryHead) NetworkResponseHash() [sha256.Size]byte {
	return head.networkResponseHash
}

// HeadResponseHash hashes the envelope returned by the provider's head query.
// It proves which block the provider identified as its head.
func (head RPCDiscoveryHead) HeadResponseHash() [sha256.Size]byte {
	return head.headResponseHash
}

// HeaderResponseHash is normally identical to HeadResponseHash. It differs
// only when a provider's head envelope omits header fields and a height-bound
// header read is required.
func (head RPCDiscoveryHead) HeaderResponseHash() [sha256.Size]byte {
	return head.headerResponseHash
}

// RPCDiscoveryBlock contains the exact payable official-USDT Transfer events
// projected from every successful transaction receipt in one hash-bound block.
// transactionCount includes successful and failed transactions and is checked
// against the provider's transaction-count endpoint, the block transaction
// list, and the complete receipt txid set.
type RPCDiscoveryBlock struct {
	block                        BlockReference
	parentHash                   BlockHash
	blockTimestamp               time.Time
	transactionCount             uint32
	transfers                    []TransferReceipt
	networkResponseHash          [sha256.Size]byte
	headerResponseHash           [sha256.Size]byte
	transactionCountResponseHash [sha256.Size]byte
	receiptsResponseHash         [sha256.Size]byte
}

func (block RPCDiscoveryBlock) Valid() bool {
	if !block.block.Valid() ||
		!validDiscoveryParent(block.block, block.parentHash) ||
		!validTRONBlockTimestamp(block.blockTimestamp) ||
		!nonzeroDigest(block.networkResponseHash) ||
		!nonzeroDigest(block.headerResponseHash) ||
		!nonzeroDigest(block.transactionCountResponseHash) ||
		!nonzeroDigest(block.receiptsResponseHash) {
		return false
	}
	type eventKey struct {
		transactionID TransactionID
		eventIndex    uint32
	}
	seen := make(map[eventKey]struct{}, len(block.transfers))
	for _, receipt := range block.transfers {
		key := eventKey{
			transactionID: receipt.TransactionID(),
			eventIndex:    receipt.EventIndex(),
		}
		if !receipt.Valid() ||
			receipt.Block() != block.block ||
			!receipt.BlockTimestamp().Equal(block.blockTimestamp) {
			return false
		}
		if _, duplicate := seen[key]; duplicate {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

func (block RPCDiscoveryBlock) Block() BlockReference {
	return block.block
}

func (block RPCDiscoveryBlock) ParentHash() BlockHash {
	return block.parentHash
}

func (block RPCDiscoveryBlock) BlockTimestamp() time.Time {
	return block.blockTimestamp
}

func (block RPCDiscoveryBlock) TransactionCount() uint32 {
	return block.transactionCount
}

func (block RPCDiscoveryBlock) Transfers() []TransferReceipt {
	return append([]TransferReceipt(nil), block.transfers...)
}

func (block RPCDiscoveryBlock) NetworkIdentity() string {
	if !block.Valid() {
		return ""
	}
	return MainnetCheckpointIdentity
}

func (block RPCDiscoveryBlock) NetworkResponseHash() [sha256.Size]byte {
	return block.networkResponseHash
}

func (block RPCDiscoveryBlock) HeaderResponseHash() [sha256.Size]byte {
	return block.headerResponseHash
}

func (block RPCDiscoveryBlock) TransactionCountResponseHash() [sha256.Size]byte {
	return block.transactionCountResponseHash
}

func (block RPCDiscoveryBlock) ReceiptsResponseHash() [sha256.Size]byte {
	return block.receiptsResponseHash
}

// LatestHead verifies the immutable Mainnet checkpoint before reading the
// FullNode latest head. It deliberately requests a header-only block envelope.
func (client *RPCClient) LatestHead(
	ctx context.Context,
) (RPCDiscoveryHead, error) {
	if client == nil || ctx == nil {
		return RPCDiscoveryHead{}, ErrInvalidRPCConfiguration
	}
	if err := ctx.Err(); err != nil {
		return RPCDiscoveryHead{}, err
	}
	networkDigest, err := client.verifyMainnetCheckpoint(ctx)
	if err != nil {
		return RPCDiscoveryHead{}, err
	}
	document, headDigest, err := client.post(
		ctx,
		latestBlockPath,
		[]byte(`{"detail":false}`),
	)
	if err != nil {
		return RPCDiscoveryHead{}, err
	}
	header, err := client.decodeDiscoveryHeader(document, 0, false)
	if err != nil {
		return RPCDiscoveryHead{}, err
	}
	return newRPCDiscoveryHead(
		header,
		networkDigest,
		headDigest,
		headDigest,
	)
}

// SolidifiedHead verifies the immutable Mainnet checkpoint before reading the
// latest SolidityNode head. The returned timestamp and parent hash come from
// the same hash-bound block header as the solidified height.
func (client *RPCClient) SolidifiedHead(
	ctx context.Context,
) (RPCDiscoveryHead, error) {
	if client == nil || ctx == nil {
		return RPCDiscoveryHead{}, ErrInvalidRPCConfiguration
	}
	if err := ctx.Err(); err != nil {
		return RPCDiscoveryHead{}, err
	}
	networkDigest, err := client.verifyMainnetCheckpoint(ctx)
	if err != nil {
		return RPCDiscoveryHead{}, err
	}
	document, headDigest, err := client.post(
		ctx,
		solidifiedBlockPath,
		[]byte(`{"detail":false}`),
	)
	if err != nil {
		return RPCDiscoveryHead{}, err
	}
	var envelope rpcBlockEnvelope
	if err := decodeStrictJSONObject(document, &envelope); err != nil {
		return RPCDiscoveryHead{}, err
	}
	var presence struct {
		BlockHeader struct {
			RawData struct {
				Timestamp  json.RawMessage `json:"timestamp"`
				ParentHash json.RawMessage `json:"parentHash"`
			} `json:"raw_data"`
		} `json:"block_header"`
	}
	if err := json.Unmarshal(document, &presence); err != nil {
		return RPCDiscoveryHead{}, ErrInvalidRPCResponse
	}
	if envelope.BlockID == "" {
		return RPCDiscoveryHead{}, ErrRPCBlockNotFound
	}
	anchor, _, err := projectBlockEnvelope(envelope, 0, false)
	if err != nil {
		return RPCDiscoveryHead{}, err
	}

	timestampMissing := len(presence.BlockHeader.RawData.Timestamp) == 0
	parentMissing := len(presence.BlockHeader.RawData.ParentHash) == 0
	headerDigest := headDigest
	var header rpcDiscoveryHeader
	if !timestampMissing && !parentMissing {
		header, err = client.projectDiscoveryHeader(envelope, 0)
	} else {
		header, headerDigest, err = client.solidifiedDiscoveryBlock(
			ctx,
			anchor.Number(),
		)
		if err == nil && header.block != anchor {
			err = ErrRPCBlockChanged
		}
		if err == nil && !timestampMissing {
			anchorTimestamp, parseErr :=
				parsePositiveUnixMilliseconds(
					envelope.BlockHeader.RawData.Timestamp,
				)
			if parseErr != nil ||
				!anchorTimestamp.Equal(header.timestamp) {
				err = ErrRPCBlockChanged
			}
		}
		if err == nil && !parentMissing {
			anchorParent, parseErr := ParseBlockHash(
				envelope.BlockHeader.RawData.ParentHash,
			)
			if parseErr != nil ||
				anchorParent != header.parentHash {
				err = ErrRPCBlockChanged
			}
		}
	}
	if err != nil {
		return RPCDiscoveryHead{}, err
	}
	return newRPCDiscoveryHead(
		header,
		networkDigest,
		headDigest,
		headerDigest,
	)
}

// ScanBlock returns a complete hash-bound confirmed-state receipt projection.
// Every height-bound read uses the SolidityNode API, and the block is read
// again after the receipt list so a provider view change cannot silently bind
// receipts to the first header.
func (client *RPCClient) ScanBlock(
	ctx context.Context,
	number uint64,
) (RPCDiscoveryBlock, error) {
	if client == nil ||
		ctx == nil ||
		number == 0 ||
		number > math.MaxInt64 {
		return RPCDiscoveryBlock{}, ErrInvalidRPCConfiguration
	}
	if err := ctx.Err(); err != nil {
		return RPCDiscoveryBlock{}, err
	}
	networkDigest, err := client.verifyMainnetCheckpoint(ctx)
	if err != nil {
		return RPCDiscoveryBlock{}, err
	}
	before, beforeDigest, err := client.discoveryBlock(ctx, number)
	if err != nil {
		return RPCDiscoveryBlock{}, err
	}
	transactionCount, transactionCountDigest, err :=
		client.discoveryTransactionCount(
			ctx,
			before,
		)
	if err != nil {
		return RPCDiscoveryBlock{}, err
	}
	receipts, receiptsDigest, err := client.discoveryReceipts(
		ctx,
		before,
		transactionCount,
	)
	if err != nil {
		return RPCDiscoveryBlock{}, err
	}
	after, _, err := client.discoveryBlock(ctx, number)
	if err != nil {
		return RPCDiscoveryBlock{}, err
	}
	if !sameDiscoveryHeader(before, after) ||
		!sameTransactionIDs(
			before.transactionIDs,
			after.transactionIDs,
		) {
		return RPCDiscoveryBlock{}, ErrRPCBlockChanged
	}
	result := RPCDiscoveryBlock{
		block:                        before.block,
		parentHash:                   before.parentHash,
		blockTimestamp:               before.timestamp,
		transactionCount:             transactionCount,
		transfers:                    receipts,
		networkResponseHash:          networkDigest,
		headerResponseHash:           beforeDigest,
		transactionCountResponseHash: transactionCountDigest,
		receiptsResponseHash:         receiptsDigest,
	}
	if !result.Valid() {
		return RPCDiscoveryBlock{}, ErrInvalidRPCResponse
	}
	return result, nil
}

type rpcDiscoveryHeader struct {
	block               BlockReference
	parentHash          BlockHash
	timestamp           time.Time
	transactionIDs      []TransactionID
	transactionsPresent bool
}

func newRPCDiscoveryHead(
	header rpcDiscoveryHeader,
	networkDigest [sha256.Size]byte,
	headDigest [sha256.Size]byte,
	headerDigest [sha256.Size]byte,
) (RPCDiscoveryHead, error) {
	result := RPCDiscoveryHead{
		block:               header.block,
		parentHash:          header.parentHash,
		blockTimestamp:      header.timestamp,
		networkResponseHash: networkDigest,
		headResponseHash:    headDigest,
		headerResponseHash:  headerDigest,
	}
	if !result.Valid() {
		return RPCDiscoveryHead{}, ErrInvalidRPCResponse
	}
	return result, nil
}

func (client *RPCClient) discoveryBlock(
	ctx context.Context,
	number uint64,
) (rpcDiscoveryHeader, [sha256.Size]byte, error) {
	body := []byte(
		`{"num":` + strconv.FormatUint(number, 10) + `}`,
	)
	document, digest, err := client.post(
		ctx,
		blockByNumberPath,
		body,
	)
	if err != nil {
		return rpcDiscoveryHeader{}, [sha256.Size]byte{}, err
	}
	header, err := client.decodeDiscoveryHeader(document, number, true)
	if err != nil {
		return rpcDiscoveryHeader{}, [sha256.Size]byte{}, err
	}
	return header, digest, nil
}

func (client *RPCClient) solidifiedDiscoveryBlock(
	ctx context.Context,
	number uint64,
) (rpcDiscoveryHeader, [sha256.Size]byte, error) {
	body := []byte(
		`{"id_or_num":"` +
			strconv.FormatUint(number, 10) +
			`","detail":false}`,
	)
	document, digest, err := client.post(
		ctx,
		solidifiedBlockPath,
		body,
	)
	if err != nil {
		return rpcDiscoveryHeader{}, [sha256.Size]byte{}, err
	}
	header, err := client.decodeDiscoveryHeader(document, number, false)
	if err != nil {
		return rpcDiscoveryHeader{}, [sha256.Size]byte{}, err
	}
	return header, digest, nil
}

func (client *RPCClient) decodeDiscoveryHeader(
	document []byte,
	expectedNumber uint64,
	requireTransactions bool,
) (rpcDiscoveryHeader, error) {
	var response rpcBlockEnvelope
	if err := decodeStrictJSONObject(document, &response); err != nil {
		return rpcDiscoveryHeader{}, err
	}
	transactionsPresent := false
	if requireTransactions {
		var presence struct {
			Transactions json.RawMessage `json:"transactions"`
		}
		if err := json.Unmarshal(document, &presence); err != nil {
			return rpcDiscoveryHeader{}, ErrInvalidRPCResponse
		}
		rawTransactions := bytes.TrimSpace(presence.Transactions)
		if bytes.Equal(rawTransactions, []byte("null")) {
			return rpcDiscoveryHeader{}, fmt.Errorf(
				"%w: block transaction list is null",
				ErrInvalidRPCResponse,
			)
		}
		transactionsPresent = len(rawTransactions) != 0
	}
	if response.BlockID == "" {
		return rpcDiscoveryHeader{}, ErrRPCBlockNotFound
	}
	header, err := client.projectDiscoveryHeader(response, expectedNumber)
	if err != nil {
		return rpcDiscoveryHeader{}, err
	}
	header.transactionsPresent = transactionsPresent
	return header, nil
}

func (client *RPCClient) projectDiscoveryHeader(
	response rpcBlockEnvelope,
	expectedNumber uint64,
) (rpcDiscoveryHeader, error) {
	block, timestamp, err := projectBlockEnvelope(
		response,
		expectedNumber,
		true,
	)
	if err != nil {
		return rpcDiscoveryHeader{}, err
	}
	parentHash, err := ParseBlockHash(
		response.BlockHeader.RawData.ParentHash,
	)
	if err != nil || !validDiscoveryParent(block, parentHash) {
		return rpcDiscoveryHeader{}, fmt.Errorf(
			"%w: parent block identifier",
			ErrInvalidRPCResponse,
		)
	}
	if len(response.Transactions) > client.maxTransactions {
		return rpcDiscoveryHeader{}, ErrRPCDiscoveryLimit
	}
	transactionIDs := make(
		[]TransactionID,
		len(response.Transactions),
	)
	seen := make(
		map[TransactionID]struct{},
		len(response.Transactions),
	)
	for index, transaction := range response.Transactions {
		transactionID, parseErr := ParseTransactionID(
			transaction.TransactionID,
		)
		if parseErr != nil {
			return rpcDiscoveryHeader{}, fmt.Errorf(
				"%w: block transaction identifier",
				ErrInvalidRPCResponse,
			)
		}
		if _, duplicate := seen[transactionID]; duplicate {
			return rpcDiscoveryHeader{}, fmt.Errorf(
				"%w: duplicate block transaction identifier",
				ErrInvalidRPCResponse,
			)
		}
		seen[transactionID] = struct{}{}
		transactionIDs[index] = transactionID
	}
	return rpcDiscoveryHeader{
		block:          block,
		parentHash:     parentHash,
		timestamp:      timestamp,
		transactionIDs: transactionIDs,
	}, nil
}

func (client *RPCClient) discoveryTransactionCount(
	ctx context.Context,
	header rpcDiscoveryHeader,
) (uint32, [sha256.Size]byte, error) {
	body := []byte(
		`{"num":` +
			strconv.FormatUint(header.block.Number(), 10) +
			`}`,
	)
	document, digest, err := client.post(
		ctx,
		transactionCountByBlockPath,
		body,
	)
	if err != nil {
		return 0, [sha256.Size]byte{}, err
	}
	var response struct {
		Count json.Number `json:"count"`
	}
	if err := decodeStrictJSONObject(document, &response); err != nil {
		return 0, [sha256.Size]byte{}, err
	}
	count, err := parseNonNegativeUint64(response.Count)
	if err != nil ||
		count > uint64(client.maxTransactions) ||
		count > math.MaxUint32 {
		if count > uint64(client.maxTransactions) {
			return 0, [sha256.Size]byte{}, ErrRPCDiscoveryLimit
		}
		return 0, [sha256.Size]byte{}, fmt.Errorf(
			"%w: block transaction count",
			ErrInvalidRPCResponse,
		)
	}
	if !header.transactionsPresent && count != 0 {
		return 0, [sha256.Size]byte{}, fmt.Errorf(
			"%w: missing non-empty block transaction list",
			ErrInvalidRPCResponse,
		)
	}
	if uint64(len(header.transactionIDs)) != count {
		return 0, [sha256.Size]byte{}, fmt.Errorf(
			"%w: block transaction list and count differ",
			ErrInvalidRPCResponse,
		)
	}
	return uint32(count), digest, nil
}

func (client *RPCClient) discoveryReceipts(
	ctx context.Context,
	header rpcDiscoveryHeader,
	transactionCount uint32,
) (
	[]TransferReceipt,
	[sha256.Size]byte,
	error,
) {
	body := []byte(
		`{"num":` +
			strconv.FormatUint(header.block.Number(), 10) +
			`}`,
	)
	document, digest, err := client.post(
		ctx,
		transactionsByBlockPath,
		body,
	)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	var response []rpcTransactionEnvelope
	if err := decodeStrictJSONArray(document, &response); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if len(response) > client.maxTransactions {
		return nil, [sha256.Size]byte{}, ErrRPCDiscoveryLimit
	}
	if uint64(len(response)) != uint64(transactionCount) ||
		len(response) != len(header.transactionIDs) {
		return nil, [sha256.Size]byte{}, fmt.Errorf(
			"%w: block count, transaction list, and receipt set differ",
			ErrInvalidRPCResponse,
		)
	}
	expected := make(
		map[TransactionID]struct{},
		len(header.transactionIDs),
	)
	for _, transactionID := range header.transactionIDs {
		expected[transactionID] = struct{}{}
	}
	receiptsByTransaction := make(
		map[TransactionID]rpcTransactionEnvelope,
		len(response),
	)
	for _, receipt := range response {
		transactionID, parseErr := ParseTransactionID(receipt.ID)
		if parseErr != nil {
			return nil, [sha256.Size]byte{}, fmt.Errorf(
				"%w: malformed receipt transaction identifier",
				ErrInvalidRPCResponse,
			)
		}
		if _, belongs := expected[transactionID]; !belongs {
			return nil, [sha256.Size]byte{}, fmt.Errorf(
				"%w: receipt transaction identifier mismatch",
				ErrInvalidRPCResponse,
			)
		}
		if _, duplicate := receiptsByTransaction[transactionID]; duplicate {
			return nil, [sha256.Size]byte{}, fmt.Errorf(
				"%w: duplicate receipt transaction identifier",
				ErrInvalidRPCResponse,
			)
		}
		receiptsByTransaction[transactionID] = receipt
	}

	transfers := make([]TransferReceipt, 0)
	totalLogs := 0
	for _, transactionID := range header.transactionIDs {
		receipt, present := receiptsByTransaction[transactionID]
		if !present {
			return nil, [sha256.Size]byte{}, fmt.Errorf(
				"%w: missing block transaction receipt",
				ErrInvalidRPCResponse,
			)
		}
		blockNumber, parseErr := parsePositiveUint64(
			receipt.BlockNumber,
		)
		if parseErr != nil || blockNumber != header.block.Number() {
			return nil, [sha256.Size]byte{}, fmt.Errorf(
				"%w: receipt block number mismatch",
				ErrInvalidRPCResponse,
			)
		}
		blockTimestamp, parseErr := parsePositiveUnixMilliseconds(
			receipt.BlockTimestamp,
		)
		if parseErr != nil ||
			!blockTimestamp.Equal(header.timestamp) {
			return nil, [sha256.Size]byte{}, fmt.Errorf(
				"%w: receipt block timestamp mismatch",
				ErrInvalidRPCResponse,
			)
		}
		if len(receipt.Log) > client.maxLogsPerTx ||
			len(receipt.Log) > math.MaxInt32 {
			return nil, [sha256.Size]byte{}, ErrRPCDiscoveryLimit
		}
		totalLogs += len(receipt.Log)
		if totalLogs > client.maxLogsPerBlock {
			return nil, [sha256.Size]byte{}, ErrRPCDiscoveryLimit
		}
		successful, executionErr := successfulRPCReceipt(receipt)
		if executionErr != nil {
			return nil, [sha256.Size]byte{}, executionErr
		}
		if !successful {
			// Failed receipt logs are deliberately not interpreted.
			continue
		}
		for logIndex, eventLog := range receipt.Log {
			transfer, target, decodeErr := decodeDiscoveryTransferLog(
				eventLog.Address,
				eventLog.Topics,
				eventLog.Data,
			)
			if decodeErr != nil {
				return nil, [sha256.Size]byte{}, decodeErr
			}
			if !target {
				continue
			}
			projected, projectErr := NewSuccessfulTransferReceipt(
				transactionID,
				uint32(logIndex),
				header.block,
				header.timestamp,
				ReceiptExecutionSuccess,
				transfer,
			)
			if projectErr != nil {
				return nil, [sha256.Size]byte{}, fmt.Errorf(
					"%w: discovery receipt projection",
					ErrInvalidRPCResponse,
				)
			}
			transfers = append(transfers, projected)
		}
	}
	return transfers, digest, nil
}

func parseNonNegativeUint64(value json.Number) (uint64, error) {
	text := value.String()
	if text == "" {
		return 0, ErrInvalidRPCResponse
	}
	for _, digit := range []byte(text) {
		if digit < '0' || digit > '9' {
			return 0, ErrInvalidRPCResponse
		}
	}
	number, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, ErrInvalidRPCResponse
	}
	return number, nil
}

func successfulRPCReceipt(
	receipt rpcTransactionEnvelope,
) (bool, error) {
	resultSuccessful := true
	result := bytes.TrimSpace(receipt.Result)
	if len(result) != 0 && !bytes.Equal(result, []byte("null")) {
		var value string
		if err := json.Unmarshal(result, &value); err != nil ||
			(value != "SUCCESS" && value != "FAILED") {
			return false, fmt.Errorf(
				"%w: transaction execution result",
				ErrInvalidRPCResponse,
			)
		}
		resultSuccessful = value == "SUCCESS"
	}

	receiptResult := receipt.Receipt.Result
	if receiptResult == "" {
		// Non-contract transactions legitimately omit receipt.result and
		// cannot produce payable VM logs.
		return resultSuccessful && len(receipt.Log) == 0, nil
	}
	if !validRPCExecutionText(receiptResult) {
		return false, fmt.Errorf(
			"%w: receipt execution result",
			ErrInvalidRPCResponse,
		)
	}
	return resultSuccessful &&
		receiptResult == string(ReceiptExecutionSuccess), nil
}

func validRPCExecutionText(value string) bool {
	if len(value) < 1 || len(value) > maximumRPCExecutionTextBytes {
		return false
	}
	for _, character := range []byte(value) {
		if (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '_' {
			continue
		}
		return false
	}
	return true
}

func decodeDiscoveryTransferLog(
	address string,
	topics []string,
	data string,
) (TransferEvent, bool, error) {
	if len(address) != 40 {
		return TransferEvent{}, false, fmt.Errorf(
			"%w: event contract address width",
			ErrInvalidRPCResponse,
		)
	}
	contract, err := parseCanonicalMainnetPayloadHex("41" + address)
	if err != nil {
		return TransferEvent{}, false, fmt.Errorf(
			"%w: event contract address",
			ErrInvalidRPCResponse,
		)
	}
	if len(topics) > maximumRPCTopicsPerEventLog {
		return TransferEvent{}, false, fmt.Errorf(
			"%w: event topic count",
			ErrInvalidRPCResponse,
		)
	}
	for _, topic := range topics {
		if _, err := decodeCanonicalFixedHex(
			topic,
			TRC20TopicLength,
			ErrInvalidRPCResponse,
		); err != nil {
			return TransferEvent{}, false, err
		}
	}
	if !validCanonicalHexBytes(data) {
		return TransferEvent{}, false, fmt.Errorf(
			"%w: event data",
			ErrInvalidRPCResponse,
		)
	}
	if !IsOfficialUSDTContract(contract) ||
		len(topics) == 0 ||
		topics[0] != TRC20TransferTopicHex {
		return TransferEvent{}, false, nil
	}
	transfer, err := DecodeOfficialUSDTTransferHex(
		"41"+address,
		topics,
		data,
	)
	if err != nil {
		// A zero-value Transfer is a real chain event but cannot satisfy an
		// invoice and the V1 amount primitive deliberately excludes it.
		if errors.Is(err, ErrInvalidAtomicAmount) {
			return TransferEvent{}, false, nil
		}
		return TransferEvent{}, false, fmt.Errorf(
			"%w: official USDT Transfer log",
			ErrInvalidRPCResponse,
		)
	}
	return transfer, true, nil
}

func validCanonicalHexBytes(value string) bool {
	if len(value)%2 != 0 {
		return false
	}
	for _, character := range []byte(value) {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validDiscoveryParent(
	block BlockReference,
	parentHash BlockHash,
) bool {
	return block.Valid() &&
		parentHash.Valid() &&
		binary.BigEndian.Uint64(parentHash[:8])+1 == block.Number()
}

func sameDiscoveryHeader(
	left rpcDiscoveryHeader,
	right rpcDiscoveryHeader,
) bool {
	return left.block == right.block &&
		left.parentHash == right.parentHash &&
		left.timestamp.Equal(right.timestamp)
}

func sameTransactionIDs(left, right []TransactionID) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		for offset := range left[index] {
			difference |= left[index][offset] ^ right[index][offset]
		}
	}
	return difference == 0
}
