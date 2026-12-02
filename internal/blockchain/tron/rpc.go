package tron

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultRPCMaxResponseBytes = int64(2 << 20)
	minimumRPCMaxResponseBytes = int64(1024)
	maximumRPCMaxResponseBytes = int64(4 << 20)
	maximumRPCJSONDepth        = 32
	defaultRPCRequestTimeout   = 5 * time.Second
	minimumRPCRequestTimeout   = 100 * time.Millisecond
	maximumRPCRequestTimeout   = 30 * time.Second
	defaultRPCMaxTransactions  = 2_048
	maximumRPCMaxTransactions  = 100_000
	defaultRPCMaxLogsPerTx     = 1_024
	maximumRPCMaxLogsPerTx     = 100_000
	defaultRPCMaxLogsPerBlock  = 8_192
	maximumRPCMaxLogsPerBlock  = 200_000

	solidifiedBlockPath       = "/walletsolidity/getblock"
	solidifiedTransactionPath = "/walletsolidity/gettransactioninfobyid"
)

var (
	ErrInvalidRPCConfiguration = errors.New(
		"invalid TRON RPC configuration",
	)
	ErrRPCRequestFailed   = errors.New("TRON RPC request failed")
	ErrInvalidRPCResponse = errors.New(
		"invalid TRON RPC response",
	)
	ErrRPCTransactionNotFound = errors.New(
		"TRON transaction is not present in the solidified view",
	)
	ErrRPCTransactionFailed = errors.New(
		"TRON smart-contract transaction failed",
	)
	ErrRPCNotSolidified = errors.New(
		"TRON transaction block is above the provider solidified head",
	)
	ErrRPCWrongNetwork = errors.New(
		"TRON provider failed the compiled Mainnet checkpoint",
	)
)

func validProviderAPIKey(value []byte) bool {
	if len(value) < 8 || len(value) > 512 {
		return false
	}
	for _, b := range value {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

// HTTPDoer is deliberately narrower than *http.Client. Production callers
// must supply a redirect-free, proxy-free transport that validates the
// configured provider destination immediately before dialing.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// secureRPCDoer is intentionally impossible to implement outside this package.
// It prevents production callers from accidentally supplying http.DefaultClient
// or another proxy/redirect/DNS-rebinding-capable client.
type secureRPCDoer interface {
	HTTPDoer
	rpcProviderHostname() string
	secureRPCTransport()
}

type RPCClientOptions struct {
	BaseURL         string
	TrustDomain     string
	Doer            HTTPDoer
	MaxResponseSize int64
	RequestTimeout  time.Duration
	// Discovery ceilings are enforced before any receipt log is projected.
	// Zero selects the fail-closed package defaults.
	MaxTransactionsPerBlock int
	MaxLogsPerTransaction   int
	MaxLogsPerBlock         int
	Now                     func() time.Time
	APIKey                  []byte
}

// RPCClient represents exactly one independently operated provider. It must
// never be shared across trust domains. TrustDomain is evidence metadata only;
// the database authorization boundary must derive the authoritative provider
// and trust-domain identity from session_user.
type RPCClient struct {
	baseURL         *url.URL
	trustDomain     string
	doer            HTTPDoer
	maxResponseSize int64
	requestTimeout  time.Duration
	maxTransactions int
	maxLogsPerTx    int
	maxLogsPerBlock int
	now             func() time.Time
	apiKey          []byte
}

type RPCFinalityEvidence struct {
	observation         FinalityObservation
	networkResponseHash [sha256.Size]byte
	headResponseHash    [sha256.Size]byte
	blockResponseHash   [sha256.Size]byte
	receiptResponseHash [sha256.Size]byte
}

func NewRPCClient(options RPCClientOptions) (*RPCClient, error) {
	baseURL, err := parseRPCBaseURL(options.BaseURL)
	doer, secureDoer := options.Doer.(secureRPCDoer)
	if err != nil ||
		!validFinalityTrustDomain(options.TrustDomain) ||
		!secureDoer ||
		isNilHTTPDoer(doer) ||
		doer.rpcProviderHostname() != baseURL.Hostname() {
		return nil, ErrInvalidRPCConfiguration
	}
	if options.MaxResponseSize == 0 {
		options.MaxResponseSize = defaultRPCMaxResponseBytes
	}
	if options.MaxResponseSize < minimumRPCMaxResponseBytes ||
		options.MaxResponseSize > maximumRPCMaxResponseBytes {
		return nil, ErrInvalidRPCConfiguration
	}
	if options.RequestTimeout == 0 {
		options.RequestTimeout = defaultRPCRequestTimeout
	}
	if options.RequestTimeout < minimumRPCRequestTimeout ||
		options.RequestTimeout > maximumRPCRequestTimeout {
		return nil, ErrInvalidRPCConfiguration
	}
	if options.MaxTransactionsPerBlock == 0 {
		options.MaxTransactionsPerBlock = defaultRPCMaxTransactions
	}
	if options.MaxTransactionsPerBlock < 1 ||
		options.MaxTransactionsPerBlock > maximumRPCMaxTransactions {
		return nil, ErrInvalidRPCConfiguration
	}
	if options.MaxLogsPerTransaction == 0 {
		options.MaxLogsPerTransaction = defaultRPCMaxLogsPerTx
	}
	if options.MaxLogsPerTransaction < 1 ||
		options.MaxLogsPerTransaction > maximumRPCMaxLogsPerTx {
		return nil, ErrInvalidRPCConfiguration
	}
	if options.MaxLogsPerBlock == 0 {
		options.MaxLogsPerBlock = defaultRPCMaxLogsPerBlock
	}
	if options.MaxLogsPerBlock < 1 ||
		options.MaxLogsPerBlock > maximumRPCMaxLogsPerBlock {
		return nil, ErrInvalidRPCConfiguration
	}
	if len(options.APIKey) > 0 && !validProviderAPIKey(options.APIKey) {
		return nil, ErrInvalidRPCConfiguration
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &RPCClient{
		baseURL:         baseURL,
		trustDomain:     options.TrustDomain,
		doer:            doer,
		maxResponseSize: options.MaxResponseSize,
		requestTimeout:  options.RequestTimeout,
		maxTransactions: options.MaxTransactionsPerBlock,
		maxLogsPerTx:    options.MaxLogsPerTransaction,
		maxLogsPerBlock: options.MaxLogsPerBlock,
		now:             options.Now,
		apiKey:          options.APIKey,
	}, nil
}

func (evidence RPCFinalityEvidence) Valid() bool {
	return evidence.observation.Valid() &&
		nonzeroDigest(evidence.networkResponseHash) &&
		nonzeroDigest(evidence.headResponseHash) &&
		nonzeroDigest(evidence.blockResponseHash) &&
		nonzeroDigest(evidence.receiptResponseHash)
}

func (evidence RPCFinalityEvidence) Observation() FinalityObservation {
	return evidence.observation
}

// NetworkIdentity is compiled into the collector and is returned only for a
// complete evidence value produced after the fixed Mainnet checkpoint check.
func (evidence RPCFinalityEvidence) NetworkIdentity() string {
	if !evidence.Valid() {
		return ""
	}
	return MainnetCheckpointIdentity
}

func (evidence RPCFinalityEvidence) NetworkResponseHash() [sha256.Size]byte {
	return evidence.networkResponseHash
}

func (evidence RPCFinalityEvidence) HeadResponseHash() [sha256.Size]byte {
	return evidence.headResponseHash
}

func (evidence RPCFinalityEvidence) BlockResponseHash() [sha256.Size]byte {
	return evidence.blockResponseHash
}

func (evidence RPCFinalityEvidence) ReceiptResponseHash() [sha256.Size]byte {
	return evidence.receiptResponseHash
}

// ObserveSolidifiedTransfer obtains a solidified head, the transaction
// receipt, and the receipt block header from the same provider. A second
// independently authorized provider must repeat this operation before a
// database decision can become SATISFIED.
func (client *RPCClient) ObserveSolidifiedTransfer(
	ctx context.Context,
	transactionID TransactionID,
	eventIndex uint32,
) (RPCFinalityEvidence, error) {
	if client == nil ||
		ctx == nil ||
		!transactionID.Valid() ||
		eventIndex > math.MaxInt32 {
		return RPCFinalityEvidence{}, ErrInvalidRPCConfiguration
	}
	if err := ctx.Err(); err != nil {
		return RPCFinalityEvidence{}, err
	}

	networkDigest, err := client.verifyMainnetCheckpoint(ctx)
	if err != nil {
		return RPCFinalityEvidence{}, err
	}
	head, headDigest, err := client.solidifiedHead(ctx)
	if err != nil {
		return RPCFinalityEvidence{}, err
	}
	info, receiptDigest, err := client.solidifiedTransaction(
		ctx,
		transactionID,
		eventIndex,
	)
	if err != nil {
		return RPCFinalityEvidence{}, err
	}
	block, blockTimestamp, blockDigest, err := client.solidifiedBlock(
		ctx,
		info.blockNumber,
	)
	if err != nil {
		return RPCFinalityEvidence{}, err
	}
	if head.Number() < block.Number() {
		return RPCFinalityEvidence{}, ErrRPCNotSolidified
	}
	if !blockTimestamp.Equal(info.blockTimestamp) {
		return RPCFinalityEvidence{}, fmt.Errorf(
			"%w: receipt and block timestamps differ",
			ErrInvalidRPCResponse,
		)
	}

	receipt, err := NewSuccessfulTransferReceipt(
		transactionID,
		eventIndex,
		block,
		blockTimestamp,
		ReceiptExecutionSuccess,
		info.transfer,
	)
	if err != nil {
		return RPCFinalityEvidence{}, fmt.Errorf(
			"%w: receipt projection",
			ErrInvalidRPCResponse,
		)
	}
	observation, err := NewSolidifiedFinalityObservation(
		client.trustDomain,
		client.now().UTC(),
		head,
		receipt,
	)
	if err != nil {
		return RPCFinalityEvidence{}, fmt.Errorf(
			"%w: finality projection",
			ErrInvalidRPCResponse,
		)
	}
	result := RPCFinalityEvidence{
		observation:         observation,
		networkResponseHash: networkDigest,
		headResponseHash:    headDigest,
		blockResponseHash:   blockDigest,
		receiptResponseHash: receiptDigest,
	}
	if !result.Valid() {
		return RPCFinalityEvidence{}, ErrInvalidRPCResponse
	}
	return result, nil
}

func (client *RPCClient) verifyMainnetCheckpoint(
	ctx context.Context,
) ([sha256.Size]byte, error) {
	block, timestamp, digest, err := client.solidifiedBlock(
		ctx,
		MainnetCheckpointBlockNumber,
	)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if block.Hash().String() != MainnetCheckpointBlockID ||
		timestamp.UnixMilli() != MainnetCheckpointTimestampMS {
		return [sha256.Size]byte{}, ErrRPCWrongNetwork
	}
	return digest, nil
}

type rpcBlockEnvelope struct {
	BlockID     string `json:"blockID"`
	BlockHeader struct {
		RawData struct {
			Number     json.Number `json:"number"`
			Timestamp  json.Number `json:"timestamp"`
			ParentHash string      `json:"parentHash"`
		} `json:"raw_data"`
	} `json:"block_header"`
	Transactions []struct {
		TransactionID string `json:"txID"`
	} `json:"transactions"`
}

type rpcTransactionEnvelope struct {
	ID             string          `json:"id"`
	BlockNumber    json.Number     `json:"blockNumber"`
	BlockTimestamp json.Number     `json:"blockTimeStamp"`
	Result         json.RawMessage `json:"result"`
	Receipt        struct {
		Result string `json:"result"`
	} `json:"receipt"`
	Log []struct {
		Address string   `json:"address"`
		Topics  []string `json:"topics"`
		Data    string   `json:"data"`
	} `json:"log"`
}

type rpcTransferProjection struct {
	blockNumber    uint64
	blockTimestamp time.Time
	transfer       TransferEvent
}

func (client *RPCClient) solidifiedHead(
	ctx context.Context,
) (BlockReference, [sha256.Size]byte, error) {
	document, digest, err := client.post(
		ctx,
		solidifiedBlockPath,
		[]byte(`{"detail":false}`),
	)
	if err != nil {
		return BlockReference{}, [sha256.Size]byte{}, err
	}
	block, _, err := decodeBlockEnvelope(document, 0, false)
	if err != nil {
		return BlockReference{}, [sha256.Size]byte{}, err
	}
	return block, digest, nil
}

func (client *RPCClient) solidifiedBlock(
	ctx context.Context,
	number uint64,
) (
	BlockReference,
	time.Time,
	[sha256.Size]byte,
	error,
) {
	if number == 0 || number > math.MaxInt64 {
		return BlockReference{}, time.Time{}, [sha256.Size]byte{},
			ErrInvalidRPCResponse
	}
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
		return BlockReference{}, time.Time{}, [sha256.Size]byte{}, err
	}
	block, timestamp, err := decodeBlockEnvelope(document, number, true)
	if err != nil {
		return BlockReference{}, time.Time{}, [sha256.Size]byte{}, err
	}
	return block, timestamp, digest, nil
}

func (client *RPCClient) solidifiedTransaction(
	ctx context.Context,
	transactionID TransactionID,
	eventIndex uint32,
) (
	rpcTransferProjection,
	[sha256.Size]byte,
	error,
) {
	body := []byte(`{"value":"` + transactionID.String() + `"}`)
	document, digest, err := client.post(
		ctx,
		solidifiedTransactionPath,
		body,
	)
	if err != nil {
		return rpcTransferProjection{}, [sha256.Size]byte{}, err
	}

	var response rpcTransactionEnvelope
	if err := decodeStrictJSONObject(document, &response); err != nil {
		return rpcTransferProjection{}, [sha256.Size]byte{}, err
	}
	if response.ID == "" {
		return rpcTransferProjection{}, [sha256.Size]byte{},
			ErrRPCTransactionNotFound
	}
	returnedID, err := ParseTransactionID(response.ID)
	if err != nil || returnedID != transactionID {
		return rpcTransferProjection{}, [sha256.Size]byte{}, fmt.Errorf(
			"%w: transaction identifier mismatch",
			ErrInvalidRPCResponse,
		)
	}
	if len(bytes.TrimSpace(response.Result)) != 0 &&
		!bytes.Equal(bytes.TrimSpace(response.Result), []byte("null")) {
		return rpcTransferProjection{}, [sha256.Size]byte{},
			ErrRPCTransactionFailed
	}
	if response.Receipt.Result != string(ReceiptExecutionSuccess) {
		return rpcTransferProjection{}, [sha256.Size]byte{},
			ErrRPCTransactionFailed
	}
	blockNumber, err := parsePositiveUint64(response.BlockNumber)
	if err != nil {
		return rpcTransferProjection{}, [sha256.Size]byte{}, err
	}
	blockTimestamp, err := parsePositiveUnixMilliseconds(
		response.BlockTimestamp,
	)
	if err != nil {
		return rpcTransferProjection{}, [sha256.Size]byte{}, err
	}
	if uint64(eventIndex) >= uint64(len(response.Log)) {
		return rpcTransferProjection{}, [sha256.Size]byte{}, fmt.Errorf(
			"%w: event index is outside the receipt log",
			ErrInvalidRPCResponse,
		)
	}
	eventLog := response.Log[eventIndex]
	// TransactionInfo log.address is a 20-byte EVM-compatible hex value.
	// TRON's canonical address is the same value prefixed with 0x41.
	if len(eventLog.Address) != 40 {
		return rpcTransferProjection{}, [sha256.Size]byte{}, fmt.Errorf(
			"%w: event contract address width",
			ErrInvalidRPCResponse,
		)
	}
	transfer, err := DecodeOfficialUSDTTransferHex(
		"41"+eventLog.Address,
		eventLog.Topics,
		eventLog.Data,
	)
	if err != nil {
		return rpcTransferProjection{}, [sha256.Size]byte{}, fmt.Errorf(
			"%w: transfer event",
			ErrInvalidRPCResponse,
		)
	}
	return rpcTransferProjection{
		blockNumber:    blockNumber,
		blockTimestamp: blockTimestamp,
		transfer:       transfer,
	}, digest, nil
}

func decodeBlockEnvelope(
	document []byte,
	expectedNumber uint64,
	requireTimestamp bool,
) (BlockReference, time.Time, error) {
	var response rpcBlockEnvelope
	if err := decodeStrictJSONObject(document, &response); err != nil {
		return BlockReference{}, time.Time{}, err
	}
	return projectBlockEnvelope(
		response,
		expectedNumber,
		requireTimestamp,
	)
}

func projectBlockEnvelope(
	response rpcBlockEnvelope,
	expectedNumber uint64,
	requireTimestamp bool,
) (BlockReference, time.Time, error) {
	hash, err := ParseBlockHash(response.BlockID)
	if err != nil {
		return BlockReference{}, time.Time{}, fmt.Errorf(
			"%w: block identifier",
			ErrInvalidRPCResponse,
		)
	}
	number, err := parsePositiveUint64(response.BlockHeader.RawData.Number)
	if err != nil {
		return BlockReference{}, time.Time{}, err
	}
	if binary.BigEndian.Uint64(hash[:8]) != number {
		return BlockReference{}, time.Time{}, fmt.Errorf(
			"%w: block identifier height mismatch",
			ErrInvalidRPCResponse,
		)
	}
	if expectedNumber != 0 && number != expectedNumber {
		return BlockReference{}, time.Time{}, fmt.Errorf(
			"%w: block number mismatch",
			ErrInvalidRPCResponse,
		)
	}
	block, err := NewBlockReference(number, hash)
	if err != nil {
		return BlockReference{}, time.Time{}, ErrInvalidRPCResponse
	}
	if !requireTimestamp {
		return block, time.Time{}, nil
	}
	timestamp, err := parsePositiveUnixMilliseconds(
		response.BlockHeader.RawData.Timestamp,
	)
	if err != nil {
		return BlockReference{}, time.Time{}, err
	}
	return block, timestamp, nil
}

func (client *RPCClient) post(
	ctx context.Context,
	path string,
	body []byte,
) ([]byte, [sha256.Size]byte, error) {
	if client == nil ||
		ctx == nil ||
		client.baseURL == nil ||
		isNilHTTPDoer(client.doer) ||
		client.requestTimeout < minimumRPCRequestTimeout ||
		client.requestTimeout > maximumRPCRequestTimeout {
		return nil, [sha256.Size]byte{}, ErrInvalidRPCConfiguration
	}
	requestContext, cancel := context.WithTimeout(ctx, client.requestTimeout)
	defer cancel()
	target := *client.baseURL
	target.Path = path
	target.RawPath = ""
	request, err := http.NewRequestWithContext(
		requestContext,
		http.MethodPost,
		target.String(),
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, [sha256.Size]byte{}, ErrInvalidRPCConfiguration
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	if len(client.apiKey) > 0 {
		request.Header.Set("TRON-PRO-API-KEY", string(client.apiKey))
	}

	response, err := client.doer.Do(request)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, [sha256.Size]byte{}, contextErr
		}
		if requestErr := requestContext.Err(); requestErr != nil {
			return nil, [sha256.Size]byte{}, requestErr
		}
		return nil, [sha256.Size]byte{}, ErrRPCRequestFailed
	}
	if response == nil || response.Body == nil {
		return nil, [sha256.Size]byte{}, ErrInvalidRPCResponse
	}
	defer response.Body.Close()
	if response.Request == nil ||
		response.Request.Method != http.MethodPost ||
		response.Request.URL == nil ||
		response.Request.URL.String() != target.String() {
		return nil, [sha256.Size]byte{}, ErrInvalidRPCResponse
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, [sha256.Size]byte{}, &RPCStatusError{
			StatusCode: response.StatusCode,
		}
	}
	document, err := io.ReadAll(io.LimitReader(
		response.Body,
		client.maxResponseSize+1,
	))
	if err != nil || int64(len(document)) > client.maxResponseSize {
		return nil, [sha256.Size]byte{}, ErrInvalidRPCResponse
	}
	if err := ctx.Err(); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if err := requestContext.Err(); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return document, sha256.Sum256(document), nil
}

type RPCStatusError struct {
	StatusCode int
}

func (err *RPCStatusError) Error() string {
	return "TRON RPC returned a non-success HTTP status"
}

func parseRPCBaseURL(raw string) (*url.URL, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, ErrInvalidRPCConfiguration
	}
	parsed, err := url.Parse(raw)
	if err != nil ||
		parsed.Scheme != "https" ||
		!validRPCProviderHostname(parsed.Hostname()) ||
		parsed.Port() != "" ||
		parsed.User != nil ||
		parsed.Opaque != "" ||
		(parsed.Path != "" && parsed.Path != "/") ||
		parsed.RawPath != "" ||
		parsed.RawQuery != "" ||
		parsed.ForceQuery ||
		parsed.Fragment != "" ||
		parsed.RawFragment != "" {
		return nil, ErrInvalidRPCConfiguration
	}
	parsed.Path = ""
	return parsed, nil
}

func validRPCProviderHostname(hostname string) bool {
	if len(hostname) < 3 ||
		len(hostname) > 253 ||
		hostname != strings.ToLower(hostname) ||
		strings.HasPrefix(hostname, ".") ||
		strings.HasSuffix(hostname, ".") ||
		!strings.Contains(hostname, ".") ||
		net.ParseIP(hostname) != nil {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 ||
			len(label) > 63 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for _, character := range []byte(label) {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func parsePositiveUint64(value json.Number) (uint64, error) {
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
	if err != nil || number == 0 {
		return 0, ErrInvalidRPCResponse
	}
	return number, nil
}

func parsePositiveUnixMilliseconds(value json.Number) (time.Time, error) {
	milliseconds, err := parsePositiveUint64(value)
	if err != nil || milliseconds > math.MaxInt64 {
		return time.Time{}, ErrInvalidRPCResponse
	}
	result := time.UnixMilli(int64(milliseconds)).UTC()
	if !validTRONBlockTimestamp(result) {
		return time.Time{}, ErrInvalidRPCResponse
	}
	return result, nil
}

func decodeStrictJSONObject(document []byte, destination any) error {
	if err := validateJSONObject(document); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	if err := decoder.Decode(destination); err != nil {
		return ErrInvalidRPCResponse
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrInvalidRPCResponse
	}
	return nil
}

func decodeStrictJSONArray(document []byte, destination any) error {
	if err := validateJSONArray(document); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	if err := decoder.Decode(destination); err != nil {
		return ErrInvalidRPCResponse
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrInvalidRPCResponse
	}
	return nil
}

func validateJSONObject(document []byte) error {
	if len(document) == 0 || !utf8.Valid(document) {
		return ErrInvalidRPCResponse
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return ErrInvalidRPCResponse
	}
	if err := validateJSONObjectMembers(decoder, 1); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalidRPCResponse
	}
	return nil
}

func validateJSONArray(document []byte) error {
	if len(document) == 0 || !utf8.Valid(document) {
		return ErrInvalidRPCResponse
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('[') {
		return ErrInvalidRPCResponse
	}
	for decoder.More() {
		if err := validateJSONValue(decoder, 2); err != nil {
			return err
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim(']') {
		return ErrInvalidRPCResponse
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalidRPCResponse
	}
	return nil
}

func validateJSONObjectMembers(
	decoder *json.Decoder,
	depth int,
) error {
	if depth > maximumRPCJSONDepth {
		return ErrInvalidRPCResponse
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok {
			return ErrInvalidRPCResponse
		}
		if _, duplicate := seen[key]; duplicate {
			return ErrInvalidRPCResponse
		}
		seen[key] = struct{}{}
		if err := validateJSONValue(decoder, depth+1); err != nil {
			return err
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return ErrInvalidRPCResponse
	}
	return nil
}

func validateJSONValue(decoder *json.Decoder, depth int) error {
	if depth > maximumRPCJSONDepth {
		return ErrInvalidRPCResponse
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrInvalidRPCResponse
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return validateJSONObjectMembers(decoder, depth)
	case '[':
		for decoder.More() {
			if err := validateJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return ErrInvalidRPCResponse
		}
		return nil
	default:
		return ErrInvalidRPCResponse
	}
}

func isNilHTTPDoer(doer HTTPDoer) bool {
	if doer == nil {
		return true
	}
	value := reflect.ValueOf(doer)
	switch value.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func nonzeroDigest(value [sha256.Size]byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined != 0
}
