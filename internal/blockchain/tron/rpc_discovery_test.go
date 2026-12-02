package tron

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const testSecondTransactionIDHex = "2222222222222222222222222222222222222222222222222222222222222222"

type discoveryRPCStep struct {
	path     string
	body     string
	document string
}

func TestRPCDiscoveryHeightReadsUseConfirmedStateAPI(t *testing.T) {
	if blockByNumberPath != "/walletsolidity/getblockbynum" ||
		transactionCountByBlockPath !=
			"/walletsolidity/gettransactioncountbyblocknum" ||
		transactionsByBlockPath !=
			"/walletsolidity/gettransactioninfobyblocknum" {
		t.Fatalf(
			"height-bound discovery paths are not confirmed-state APIs: %q %q %q",
			blockByNumberPath,
			transactionCountByBlockPath,
			transactionsByBlockPath,
		)
	}
}

func TestRPCClientLatestHead(t *testing.T) {
	headNumber := uint64(120)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path: latestBlockPath,
			body: `{"detail":false}`,
			document: discoveryBlockJSON(
				headNumber,
				testBlockID(headNumber, "a"),
				testBlockID(headNumber-1, "b"),
				testBlockTimestampMS,
				nil,
			),
		},
	)

	head, err := client.LatestHead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !head.Valid() ||
		head.NetworkIdentity() != MainnetCheckpointIdentity ||
		head.Block().Number() != headNumber ||
		head.ParentHash().String() != testBlockID(headNumber-1, "b") ||
		head.BlockTimestamp().UnixMilli() != testBlockTimestampMS ||
		head.NetworkResponseHash() == [32]byte{} ||
		head.HeadResponseHash() == [32]byte{} ||
		head.HeaderResponseHash() != head.HeadResponseHash() {
		t.Fatalf("unexpected latest head: %+v", head)
	}
}

func TestRPCClientSolidifiedHead(t *testing.T) {
	headNumber := uint64(115)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path: solidifiedBlockPath,
			body: `{"detail":false}`,
			document: discoveryBlockJSON(
				headNumber,
				testBlockID(headNumber, "a"),
				testBlockID(headNumber-1, "b"),
				testBlockTimestampMS,
				nil,
			),
		},
	)

	head, err := client.SolidifiedHead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !head.Valid() ||
		head.Block().Number() != headNumber ||
		head.BlockTimestamp().UnixMilli() != testBlockTimestampMS ||
		head.HeaderResponseHash() != head.HeadResponseHash() {
		t.Fatalf("unexpected solidified head: %+v", head)
	}
}

func TestRPCClientSolidifiedHeadFetchesMissingHeaderFieldsByHeight(
	t *testing.T,
) {
	headNumber := uint64(115)
	headHash := testBlockID(headNumber, "a")
	headerDocument := discoveryBlockJSON(
		headNumber,
		headHash,
		testBlockID(headNumber-1, "b"),
		testBlockTimestampMS,
		nil,
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path: solidifiedBlockPath,
			body: `{"detail":false}`,
			document: fmt.Sprintf(
				`{"blockID":"%s","block_header":{"raw_data":{`+
					`"number":%d}}}`,
				headHash,
				headNumber,
			),
		},
		discoveryRPCStep{
			path:     solidifiedBlockPath,
			body:     `{"id_or_num":"115","detail":false}`,
			document: headerDocument,
		},
	)

	head, err := client.SolidifiedHead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !head.Valid() ||
		head.Block().Number() != headNumber ||
		head.HeadResponseHash() == head.HeaderResponseHash() {
		t.Fatalf("unexpected fallback solidified head: %+v", head)
	}
}

func TestRPCClientSolidifiedHeadDoesNotFallbackFromNullTimestamp(
	t *testing.T,
) {
	headNumber := uint64(115)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path: solidifiedBlockPath,
			body: `{"detail":false}`,
			document: fmt.Sprintf(
				`{"blockID":"%s","block_header":{"raw_data":{`+
					`"number":%d,"timestamp":null,"parentHash":"%s"}}}`,
				testBlockID(headNumber, "a"),
				headNumber,
				testBlockID(headNumber-1, "b"),
			),
		},
	)

	_, err := client.SolidifiedHead(context.Background())
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockProjectsCompleteTransferSet(t *testing.T) {
	fixture := validRPCFixture()
	blockDocument := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID, testSecondTransactionIDHex},
	)
	irrelevantLog := `{"address":"0000000000000000000000000000000000000000",` +
		`"topics":[],"data":""}`
	successfulReceipt := discoveryReceiptJSON(
		fixture.transactionID,
		fixture.blockNumber,
		fixture.blockTimestamp,
		"",
		"SUCCESS",
		[]string{irrelevantLog, transferLogJSON(fixture)},
	)
	// A failed transaction can still carry a syntactically valid Transfer log.
	// It must count toward ceilings but must never be accepted.
	failedReceipt := discoveryReceiptJSON(
		testSecondTransactionIDHex,
		fixture.blockNumber,
		fixture.blockTimestamp,
		"FAILED",
		"FAILED",
		[]string{transferLogJSON(fixture)},
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
		discoveryTransactionCountStep(2),
		discoveryRPCStep{
			path: transactionsByBlockPath,
			body: `{"num":100}`,
			// The API does not need to preserve block transaction order;
			// completeness is verified as an exact txid set.
			document: `[` + failedReceipt + `,` + successfulReceipt + `]`,
		},
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
	)

	block, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if err != nil {
		t.Fatal(err)
	}
	transfers := block.Transfers()
	countDigest := sha256.Sum256([]byte(`{"count":2}`))
	if !block.Valid() ||
		block.NetworkIdentity() != MainnetCheckpointIdentity ||
		block.TransactionCount() != 2 ||
		len(transfers) != 1 ||
		transfers[0].EventIndex() != 1 ||
		transfers[0].TransactionID().String() != fixture.transactionID ||
		transfers[0].Block().Hash().String() != testBlockHashHex ||
		transfers[0].BlockTimestamp().UnixMilli() !=
			fixture.blockTimestamp ||
		transfers[0].Transfer().Amount().AtomicString() != "1000000" ||
		transfers[0].Transfer().Amount().DecimalString() != "1.000000" ||
		block.NetworkResponseHash() == [32]byte{} ||
		block.HeaderResponseHash() == [32]byte{} ||
		block.TransactionCountResponseHash() != countDigest ||
		block.ReceiptsResponseHash() == [32]byte{} {
		t.Fatalf("unexpected discovery projection: %+v", block)
	}
	withoutCountEvidence := block
	withoutCountEvidence.transactionCountResponseHash = [32]byte{}
	if withoutCountEvidence.Valid() {
		t.Fatal("block accepted without transaction-count evidence")
	}
	contractAddress, ok := EncodeMainnetAddress(
		transfers[0].Transfer().Contract(),
	)
	if !ok || contractAddress != OfficialUSDTContractAddress {
		t.Fatalf("contract address = %q, %v", contractAddress, ok)
	}
	fromAddress, fromOK := EncodeMainnetAddress(
		transfers[0].Transfer().From(),
	)
	toAddress, toOK := EncodeMainnetAddress(
		transfers[0].Transfer().To(),
	)
	if !fromOK || !toOK ||
		!ValidMainnetAddress(fromAddress) ||
		!ValidMainnetAddress(toAddress) {
		t.Fatalf(
			"projected display addresses = %q/%v, %q/%v",
			fromAddress,
			fromOK,
			toAddress,
			toOK,
		)
	}

	// The public slice is a defensive copy.
	transfers[0] = TransferReceipt{}
	if len(block.Transfers()) != 1 || !block.Transfers()[0].Valid() {
		t.Fatal("mutating the returned transfer slice changed the block")
	}
}

func TestRPCClientScanBlockRequiresHashBoundTransactionList(t *testing.T) {
	fixture := validRPCFixture()
	document := fmt.Sprintf(
		`{"blockID":"%s","block_header":{"raw_data":{`+
			`"number":%d,"timestamp":%d,"parentHash":"%s"}},`+
			`"transactions":null}`,
		testBlockHashHex,
		fixture.blockNumber,
		fixture.blockTimestamp,
		testBlockID(fixture.blockNumber-1, "c"),
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: document,
		},
	)
	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockRejectsMissingTransactionsWhenCountIsNonZero(
	t *testing.T,
) {
	fixture := validRPCFixture()
	document := fmt.Sprintf(
		`{"blockID":"%s","block_header":{"raw_data":{`+
			`"number":%d,"timestamp":%d,"parentHash":"%s"}}}`,
		testBlockHashHex,
		fixture.blockNumber,
		fixture.blockTimestamp,
		testBlockID(fixture.blockNumber-1, "c"),
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: document,
		},
		discoveryTransactionCountStep(1),
	)

	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockRejectsTransactionListCountConflict(t *testing.T) {
	fixture := validRPCFixture()
	document := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID},
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: document,
		},
		discoveryTransactionCountStep(0),
	)

	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockRejectsInvalidTransactionCountResponse(
	t *testing.T,
) {
	fixture := validRPCFixture()
	document := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		nil,
	)
	tests := map[string]string{
		"missing":   `{}`,
		"null":      `{"count":null}`,
		"negative":  `{"count":-1}`,
		"fraction":  `{"count":0.5}`,
		"duplicate": `{"count":0,"count":0}`,
	}
	for name, countDocument := range tests {
		t.Run(name, func(t *testing.T) {
			client := newDiscoveryRPCClient(
				t,
				nil,
				discoveryRPCStep{
					path:     blockByNumberPath,
					body:     `{"num":100}`,
					document: document,
				},
				discoveryRPCStep{
					path:     transactionCountByBlockPath,
					body:     `{"num":100}`,
					document: countDocument,
				},
			)

			_, err := client.ScanBlock(
				context.Background(),
				fixture.blockNumber,
			)
			if !errors.Is(err, ErrInvalidRPCResponse) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestRPCClientScanBlockRejectsReceiptHeaderMismatch(t *testing.T) {
	fixture := validRPCFixture()
	blockDocument := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID},
	)
	tests := map[string]string{
		"transaction": discoveryReceiptJSON(
			testSecondTransactionIDHex,
			fixture.blockNumber,
			fixture.blockTimestamp,
			"",
			"SUCCESS",
			[]string{transferLogJSON(fixture)},
		),
		"block number": discoveryReceiptJSON(
			fixture.transactionID,
			fixture.blockNumber+1,
			fixture.blockTimestamp,
			"",
			"SUCCESS",
			[]string{transferLogJSON(fixture)},
		),
		"timestamp": discoveryReceiptJSON(
			fixture.transactionID,
			fixture.blockNumber,
			fixture.blockTimestamp+3000,
			"",
			"SUCCESS",
			[]string{transferLogJSON(fixture)},
		),
	}
	for name, receipt := range tests {
		t.Run(name, func(t *testing.T) {
			client := newDiscoveryRPCClient(
				t,
				nil,
				discoveryRPCStep{
					path:     blockByNumberPath,
					body:     `{"num":100}`,
					document: blockDocument,
				},
				discoveryTransactionCountStep(1),
				discoveryRPCStep{
					path:     transactionsByBlockPath,
					body:     `{"num":100}`,
					document: `[` + receipt + `]`,
				},
			)
			_, err := client.ScanBlock(
				context.Background(),
				fixture.blockNumber,
			)
			if !errors.Is(err, ErrInvalidRPCResponse) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestRPCClientScanBlockRejectsIncompleteReceiptSet(t *testing.T) {
	fixture := validRPCFixture()
	blockDocument := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID},
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
		discoveryTransactionCountStep(1),
		discoveryRPCStep{
			path:     transactionsByBlockPath,
			body:     `{"num":100}`,
			document: `[]`,
		},
	)

	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockDetectsConcurrentReorganization(t *testing.T) {
	fixture := validRPCFixture()
	before := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID},
	)
	after := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockID(fixture.blockNumber, "d"),
		testBlockID(fixture.blockNumber-1, "e"),
		fixture.blockTimestamp+3000,
		[]string{fixture.transactionID},
	)
	receipt := discoveryReceiptJSON(
		fixture.transactionID,
		fixture.blockNumber,
		fixture.blockTimestamp,
		"",
		"SUCCESS",
		[]string{transferLogJSON(fixture)},
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path: blockByNumberPath, body: `{"num":100}`, document: before,
		},
		discoveryTransactionCountStep(1),
		discoveryRPCStep{
			path: transactionsByBlockPath, body: `{"num":100}`,
			document: `[` + receipt + `]`,
		},
		discoveryRPCStep{
			path: blockByNumberPath, body: `{"num":100}`, document: after,
		},
	)

	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrRPCBlockChanged) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockEnforcesDiscoveryLimits(t *testing.T) {
	fixture := validRPCFixture()
	blockDocument := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID},
	)
	receipt := discoveryReceiptJSON(
		fixture.transactionID,
		fixture.blockNumber,
		fixture.blockTimestamp,
		"",
		"SUCCESS",
		[]string{
			transferLogJSON(fixture),
			transferLogJSON(fixture),
		},
	)
	client := newDiscoveryRPCClient(
		t,
		func(options *RPCClientOptions) {
			options.MaxLogsPerTransaction = 1
			options.MaxLogsPerBlock = 1
		},
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
		discoveryTransactionCountStep(1),
		discoveryRPCStep{
			path:     transactionsByBlockPath,
			body:     `{"num":100}`,
			document: `[` + receipt + `]`,
		},
	)

	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrRPCDiscoveryLimit) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockEnforcesTransactionLimit(t *testing.T) {
	fixture := validRPCFixture()
	blockDocument := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID, testSecondTransactionIDHex},
	)
	client := newDiscoveryRPCClient(
		t,
		func(options *RPCClientOptions) {
			options.MaxTransactionsPerBlock = 1
		},
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
	)

	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrRPCDiscoveryLimit) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockAcceptsCompleteEmptyBlock(t *testing.T) {
	fixture := validRPCFixture()
	// Protobuf JSON may omit an empty repeated transactions field.
	blockDocument := fmt.Sprintf(
		`{"blockID":"%s","block_header":{"raw_data":{`+
			`"number":%d,"timestamp":%d,"parentHash":"%s"}}}`,
		testBlockHashHex,
		fixture.blockNumber,
		fixture.blockTimestamp,
		testBlockID(fixture.blockNumber-1, "c"),
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
		discoveryTransactionCountStep(0),
		discoveryRPCStep{
			path:     transactionsByBlockPath,
			body:     `{"num":100}`,
			document: `[]`,
		},
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
	)

	block, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !block.Valid() ||
		block.TransactionCount() != 0 ||
		len(block.Transfers()) != 0 {
		t.Fatalf("unexpected empty block projection: %+v", block)
	}
}

func TestRPCClientScanBlockStrictlyValidatesSuccessfulLogs(t *testing.T) {
	fixture := validRPCFixture()
	blockDocument := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID},
	)
	malformedLog := `{"address":"` + fixture.eventAddress +
		`","topics":["` + TRC20TransferTopicHex +
		`"],"data":"00"}`
	receipt := discoveryReceiptJSON(
		fixture.transactionID,
		fixture.blockNumber,
		fixture.blockTimestamp,
		"",
		"SUCCESS",
		[]string{malformedLog},
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
		discoveryTransactionCountStep(1),
		discoveryRPCStep{
			path:     transactionsByBlockPath,
			body:     `{"num":100}`,
			document: `[` + receipt + `]`,
		},
	)

	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientScanBlockRejectsDuplicateKeysInsideReceiptArray(
	t *testing.T,
) {
	fixture := validRPCFixture()
	blockDocument := discoveryBlockJSON(
		fixture.blockNumber,
		testBlockHashHex,
		testBlockID(fixture.blockNumber-1, "c"),
		fixture.blockTimestamp,
		[]string{fixture.transactionID},
	)
	duplicateReceipt := fmt.Sprintf(
		`[{"id":"%s","id":"%s"}]`,
		fixture.transactionID,
		fixture.transactionID,
	)
	client := newDiscoveryRPCClient(
		t,
		nil,
		discoveryRPCStep{
			path:     blockByNumberPath,
			body:     `{"num":100}`,
			document: blockDocument,
		},
		discoveryTransactionCountStep(1),
		discoveryRPCStep{
			path:     transactionsByBlockPath,
			body:     `{"num":100}`,
			document: duplicateReceipt,
		},
	)

	_, err := client.ScanBlock(
		context.Background(),
		fixture.blockNumber,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestDecodeStrictJSONArrayRejectsExcessiveDepth(t *testing.T) {
	document := strings.Repeat("[", maximumRPCJSONDepth+2) +
		"0" +
		strings.Repeat("]", maximumRPCJSONDepth+2)
	var destination any
	err := decodeStrictJSONArray([]byte(document), &destination)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientRejectsUnsafeDiscoveryLimits(t *testing.T) {
	doer := rpcDoerFunc(func(
		_ *http.Request,
	) (*http.Response, error) {
		return nil, errors.New("not called")
	})
	tests := map[string]func(*RPCClientOptions){
		"transactions": func(options *RPCClientOptions) {
			options.MaxTransactionsPerBlock =
				maximumRPCMaxTransactions + 1
		},
		"logs per transaction": func(options *RPCClientOptions) {
			options.MaxLogsPerTransaction =
				maximumRPCMaxLogsPerTx + 1
		},
		"logs per block": func(options *RPCClientOptions) {
			options.MaxLogsPerBlock =
				maximumRPCMaxLogsPerBlock + 1
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			options := RPCClientOptions{
				BaseURL:     testRPCBaseURL,
				TrustDomain: testRPCTrustDomain,
				Doer:        doer,
			}
			mutate(&options)
			client, err := NewRPCClient(options)
			if client != nil ||
				!errors.Is(err, ErrInvalidRPCConfiguration) {
				t.Fatalf("NewRPCClient() = %#v, %v", client, err)
			}
		})
	}
}

func newDiscoveryRPCClient(
	t *testing.T,
	configure func(*RPCClientOptions),
	steps ...discoveryRPCStep,
) *RPCClient {
	t.Helper()
	steps = append([]discoveryRPCStep{{
		path: solidifiedBlockPath,
		body: `{"id_or_num":"7000000","detail":false}`,
		document: blockJSON(
			MainnetCheckpointBlockNumber,
			MainnetCheckpointBlockID,
			MainnetCheckpointTimestampMS,
		),
	}}, steps...)
	index := 0
	options := RPCClientOptions{
		BaseURL:     testRPCBaseURL,
		TrustDomain: testRPCTrustDomain,
		Doer: rpcDoerFunc(func(
			request *http.Request,
		) (*http.Response, error) {
			if index >= len(steps) {
				t.Fatalf("unexpected request %s", request.URL)
			}
			step := steps[index]
			requestBody, err := io.ReadAll(request.Body)
			if err != nil ||
				request.Method != http.MethodPost ||
				request.URL.Scheme != "https" ||
				request.URL.Host != "tron-a.example.com" ||
				request.URL.Path != step.path ||
				string(requestBody) != step.body ||
				request.Header.Get("Accept") != "application/json" ||
				request.Header.Get("Content-Type") !=
					"application/json" {
				t.Fatalf(
					"request %d = %s %s body=%q headers=%#v err=%v",
					index,
					request.Method,
					request.URL,
					requestBody,
					request.Header,
					err,
				)
			}
			index++
			return rpcHTTPResponse(
				request,
				http.StatusOK,
				step.document,
			), nil
		}),
	}
	if configure != nil {
		configure(&options)
	}
	client, err := NewRPCClient(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() && index != len(steps) {
			t.Errorf(
				"RPC request count = %d; want %d",
				index,
				len(steps),
			)
		}
	})
	return client
}

func discoveryBlockJSON(
	number uint64,
	hash string,
	parentHash string,
	timestamp int64,
	transactionIDs []string,
) string {
	transactions := make([]string, len(transactionIDs))
	for index, transactionID := range transactionIDs {
		transactions[index] = `{"txID":"` + transactionID + `"}`
	}
	return fmt.Sprintf(
		`{"blockID":"%s","block_header":{"raw_data":{`+
			`"number":%d,"timestamp":%d,"parentHash":"%s"}},`+
			`"transactions":[%s]}`,
		hash,
		number,
		timestamp,
		parentHash,
		strings.Join(transactions, ","),
	)
}

func discoveryTransactionCountStep(count uint64) discoveryRPCStep {
	return discoveryRPCStep{
		path:     transactionCountByBlockPath,
		body:     `{"num":100}`,
		document: fmt.Sprintf(`{"count":%d}`, count),
	}
}

func discoveryReceiptJSON(
	transactionID string,
	blockNumber uint64,
	blockTimestamp int64,
	result string,
	receiptResult string,
	logs []string,
) string {
	resultField := ""
	if result != "" {
		resultField = `,"result":"` + result + `"`
	}
	return fmt.Sprintf(
		`{"id":"%s","blockNumber":%d,"blockTimeStamp":%d%s,`+
			`"receipt":{"result":"%s"},"log":[%s]}`,
		transactionID,
		blockNumber,
		blockTimestamp,
		resultField,
		receiptResult,
		strings.Join(logs, ","),
	)
}
