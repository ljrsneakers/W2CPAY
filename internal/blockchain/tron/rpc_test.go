package tron

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	testRPCBaseURL       = "https://tron-a.example.com"
	testRPCTrustDomain   = "operator-a.example"
	testTransactionIDHex = "1111111111111111111111111111111111111111111111111111111111111111"
	testHeadHashHex      = "0000000000000078aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testBlockHashHex     = "0000000000000064bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testBlockTimestampMS = int64(1785412800000)
)

type rpcDoerFunc func(*http.Request) (*http.Response, error)

func (function rpcDoerFunc) Do(
	request *http.Request,
) (*http.Response, error) {
	return function(request)
}

func (rpcDoerFunc) rpcProviderHostname() string {
	return "tron-a.example.com"
}

func (rpcDoerFunc) secureRPCTransport() {}

func TestRPCClientAddsProviderAPIKeyHeader(t *testing.T) {
	const secret = "provider-secret-key-123"
	client, err := NewRPCClient(RPCClientOptions{BaseURL: testRPCBaseURL, TrustDomain: testRPCTrustDomain, APIKey: []byte(secret), Doer: rpcDoerFunc(func(request *http.Request) (*http.Response, error) {
		if got := request.Header.Get("TRON-PRO-API-KEY"); got != secret {
			t.Fatalf("API key header=%q", got)
		}
		return rpcHTTPResponse(request, http.StatusOK, `{}`), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = client.post(context.Background(), "/wallet/getnowblock", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
}

func TestRPCClientRejectsUnsafeProviderAPIKey(t *testing.T) {
	for _, key := range [][]byte{[]byte("short"), []byte("provider-key\nheader: injected")} {
		if _, err := NewRPCClient(RPCClientOptions{BaseURL: testRPCBaseURL, TrustDomain: testRPCTrustDomain, APIKey: key, Doer: rpcDoerFunc(func(*http.Request) (*http.Response, error) { return nil, nil })}); err != ErrInvalidRPCConfiguration {
			t.Fatalf("key accepted error=%v", err)
		}
	}
}

type rpcFixture struct {
	headNumber     uint64
	blockNumber    uint64
	blockTimestamp int64
	receiptResult  string
	transactionID  string
	eventAddress   string
	eventTopics    []string
	eventData      string
}

func validRPCFixture() rpcFixture {
	return rpcFixture{
		headNumber:     120,
		blockNumber:    100,
		blockTimestamp: testBlockTimestampMS,
		receiptResult:  "SUCCESS",
		transactionID:  testTransactionIDHex,
		eventAddress:   "a614f803b6fd780986a42c78ec9c7f77e6ded13c",
		eventTopics: []string{
			TRC20TransferTopicHex,
			"00000000000000000000000079309abcff2cf531070ca9222a1f72c4a5136874",
			"00000000000000000000000081b64b1c09d448d25c9eeb3ee3b8f3348a694c96",
		},
		eventData: fmt.Sprintf("%064x", 1_000_000),
	}
}

func TestRPCClientObserveSolidifiedTransfer(t *testing.T) {
	fixture := validRPCFixture()
	client := newFixtureRPCClient(t, fixture)
	transactionID, err := ParseTransactionID(testTransactionIDHex)
	if err != nil {
		t.Fatal(err)
	}

	evidence, err := client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !evidence.Valid() {
		t.Fatal("evidence is not valid")
	}
	if evidence.NetworkIdentity() != MainnetCheckpointIdentity {
		t.Fatalf(
			"network identity = %q; want %q",
			evidence.NetworkIdentity(),
			MainnetCheckpointIdentity,
		)
	}
	observation := evidence.Observation()
	if observation.TrustDomain() != testRPCTrustDomain ||
		observation.SolidifiedHead().Number() != fixture.headNumber ||
		observation.Receipt().Block().Number() != fixture.blockNumber ||
		observation.Receipt().TransactionID() != transactionID ||
		observation.Receipt().EventIndex() != 0 ||
		observation.Receipt().Transfer().Amount().AtomicString() !=
			"1000000" ||
		observation.Receipt().Transfer().Amount().DecimalString() !=
			"1.000000" {
		t.Fatalf("unexpected observation projection: %+v", observation)
	}
	if evidence.NetworkResponseHash() == [32]byte{} ||
		evidence.HeadResponseHash() == [32]byte{} ||
		evidence.BlockResponseHash() == [32]byte{} ||
		evidence.ReceiptResponseHash() == [32]byte{} {
		t.Fatal("raw response hashes were not retained")
	}
}

func TestRPCFinalityEvidenceRejectsUnverifiedNetworkIdentity(t *testing.T) {
	var evidence RPCFinalityEvidence
	if evidence.NetworkIdentity() != "" {
		t.Fatal("zero evidence exposed a network identity")
	}
}

func TestRPCClientRejectsUnsafeConfiguration(t *testing.T) {
	validDoer := rpcDoerFunc(func(
		_ *http.Request,
	) (*http.Response, error) {
		return nil, errors.New("not called")
	})
	tests := map[string]RPCClientOptions{
		"empty": {},
		"http": {
			BaseURL:     "http://tron-a.example.com",
			TrustDomain: testRPCTrustDomain,
			Doer:        validDoer,
		},
		"credentials": {
			BaseURL:     "https://user@tron-a.example.com",
			TrustDomain: testRPCTrustDomain,
			Doer:        validDoer,
		},
		"port": {
			BaseURL:     "https://tron-a.example.com:8443",
			TrustDomain: testRPCTrustDomain,
			Doer:        validDoer,
		},
		"ip literal": {
			BaseURL:     "https://127.0.0.1",
			TrustDomain: testRPCTrustDomain,
			Doer:        validDoer,
		},
		"localhost": {
			BaseURL:     "https://localhost",
			TrustDomain: testRPCTrustDomain,
			Doer:        validDoer,
		},
		"uppercase hostname": {
			BaseURL:     "https://TRON-a.example.com",
			TrustDomain: testRPCTrustDomain,
			Doer:        validDoer,
		},
		"path": {
			BaseURL:     "https://tron-a.example.com/rpc",
			TrustDomain: testRPCTrustDomain,
			Doer:        validDoer,
		},
		"query": {
			BaseURL:     "https://tron-a.example.com?secret=value",
			TrustDomain: testRPCTrustDomain,
			Doer:        validDoer,
		},
		"invalid trust domain": {
			BaseURL:     testRPCBaseURL,
			TrustDomain: "Operator A",
			Doer:        validDoer,
		},
		"nil doer": {
			BaseURL:     testRPCBaseURL,
			TrustDomain: testRPCTrustDomain,
		},
		"small response ceiling": {
			BaseURL:         testRPCBaseURL,
			TrustDomain:     testRPCTrustDomain,
			Doer:            validDoer,
			MaxResponseSize: 1023,
		},
		"short request timeout": {
			BaseURL:        testRPCBaseURL,
			TrustDomain:    testRPCTrustDomain,
			Doer:           validDoer,
			RequestTimeout: minimumRPCRequestTimeout - time.Millisecond,
		},
	}
	for name, options := range tests {
		t.Run(name, func(t *testing.T) {
			client, err := NewRPCClient(options)
			if client != nil ||
				!errors.Is(err, ErrInvalidRPCConfiguration) {
				t.Fatalf("NewRPCClient() = %#v, %v", client, err)
			}
		})
	}
}

func TestRPCClientRejectsFailedReceipt(t *testing.T) {
	fixture := validRPCFixture()
	fixture.receiptResult = "FAILED"
	client := newFixtureRPCClient(t, fixture)
	transactionID, _ := ParseTransactionID(testTransactionIDHex)

	_, err := client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if !errors.Is(err, ErrRPCTransactionFailed) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientRejectsHeadBehindTransaction(t *testing.T) {
	fixture := validRPCFixture()
	fixture.headNumber = fixture.blockNumber - 1
	client := newFixtureRPCClient(t, fixture)
	transactionID, _ := ParseTransactionID(testTransactionIDHex)

	_, err := client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if !errors.Is(err, ErrRPCNotSolidified) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientRejectsReceiptBlockTimestampMismatch(t *testing.T) {
	fixture := validRPCFixture()
	client := newSequenceRPCClient(
		t,
		blockJSON(fixture.headNumber, testBlockID(fixture.headNumber, "a"), 0),
		transactionJSON(fixture),
		blockJSON(
			fixture.blockNumber,
			testBlockID(fixture.blockNumber, "b"),
			fixture.blockTimestamp+3000,
		),
	)
	transactionID, _ := ParseTransactionID(testTransactionIDHex)

	_, err := client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientRejectsBlockIdentifierHeightMismatch(t *testing.T) {
	fixture := validRPCFixture()
	client := newSequenceRPCClient(
		t,
		blockJSON(fixture.headNumber, testBlockHashHex, 0),
	)
	transactionID, _ := ParseTransactionID(testTransactionIDHex)

	_, err := client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientRejectsWrongMainnetCheckpoint(t *testing.T) {
	doer := rpcDoerFunc(func(
		request *http.Request,
	) (*http.Response, error) {
		return rpcHTTPResponse(
			request,
			http.StatusOK,
			blockJSON(
				MainnetCheckpointBlockNumber,
				testBlockID(MainnetCheckpointBlockNumber, "c"),
				MainnetCheckpointTimestampMS,
			),
		), nil
	})
	client, err := NewRPCClient(RPCClientOptions{
		BaseURL:     testRPCBaseURL,
		TrustDomain: testRPCTrustDomain,
		Doer:        doer,
	})
	if err != nil {
		t.Fatal(err)
	}
	transactionID, _ := ParseTransactionID(testTransactionIDHex)
	_, err = client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if !errors.Is(err, ErrRPCWrongNetwork) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientRejectsWrongEventAndIndex(t *testing.T) {
	tests := map[string]func(*rpcFixture, *uint32){
		"wrong contract": func(fixture *rpcFixture, _ *uint32) {
			fixture.eventAddress =
				"b614f803b6fd780986a42c78ec9c7f77e6ded13c"
		},
		"wrong topic": func(fixture *rpcFixture, _ *uint32) {
			fixture.eventTopics[0] = strings.Repeat("0", 64)
		},
		"missing index": func(_ *rpcFixture, index *uint32) {
			*index = 1
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := validRPCFixture()
			var eventIndex uint32
			mutate(&fixture, &eventIndex)
			client := newFixtureRPCClient(t, fixture)
			transactionID, _ := ParseTransactionID(testTransactionIDHex)
			_, err := client.ObserveSolidifiedTransfer(
				context.Background(),
				transactionID,
				eventIndex,
			)
			if !errors.Is(err, ErrInvalidRPCResponse) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestRPCClientUsesOriginalReceiptLogOrdinal(t *testing.T) {
	fixture := validRPCFixture()
	validLog := transferLogJSON(fixture)
	transactionDocument := fmt.Sprintf(
		`{"id":"%s","blockNumber":%d,"blockTimeStamp":%d,`+
			`"receipt":{"result":"SUCCESS"},"log":[`+
			`{"address":"0000000000000000000000000000000000000000",`+
			`"topics":[],"data":""},%s]}`,
		fixture.transactionID,
		fixture.blockNumber,
		fixture.blockTimestamp,
		validLog,
	)
	client := newSequenceRPCClient(
		t,
		blockJSON(fixture.headNumber, testHeadHashHex, 0),
		transactionDocument,
		blockJSON(
			fixture.blockNumber,
			testBlockHashHex,
			fixture.blockTimestamp,
		),
	)
	transactionID, _ := ParseTransactionID(testTransactionIDHex)
	evidence, err := client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Observation().Receipt().EventIndex() != 1 ||
		evidence.Observation().Receipt().Transfer().Amount().
			AtomicString() != "1000000" {
		t.Fatalf("unexpected ordinal projection: %+v", evidence)
	}
}

func TestRPCClientRejectsDuplicateJSONKeys(t *testing.T) {
	fixture := validRPCFixture()
	duplicateReceipt := `{"id":"` + testTransactionIDHex +
		`","id":"` + testTransactionIDHex + `"}`
	client := newSequenceRPCClient(
		t,
		blockJSON(fixture.headNumber, testHeadHashHex, 0),
		duplicateReceipt,
	)
	transactionID, _ := ParseTransactionID(testTransactionIDHex)
	_, err := client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientRejectsOversizedResponse(t *testing.T) {
	client, err := NewRPCClient(RPCClientOptions{
		BaseURL:         testRPCBaseURL,
		TrustDomain:     testRPCTrustDomain,
		MaxResponseSize: 1024,
		Doer: rpcDoerFunc(func(
			request *http.Request,
		) (*http.Response, error) {
			return rpcHTTPResponse(
				request,
				http.StatusOK,
				strings.Repeat("x", 1025),
			), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	transactionID, _ := ParseTransactionID(testTransactionIDHex)
	_, err = client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if !errors.Is(err, ErrInvalidRPCResponse) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientPreservesContextCancellation(t *testing.T) {
	client, err := NewRPCClient(RPCClientOptions{
		BaseURL:     testRPCBaseURL,
		TrustDomain: testRPCTrustDomain,
		Doer: rpcDoerFunc(func(
			request *http.Request,
		) (*http.Response, error) {
			<-request.Context().Done()
			return nil, request.Context().Err()
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	transactionID, _ := ParseTransactionID(testTransactionIDHex)
	_, err = client.ObserveSolidifiedTransfer(ctx, transactionID, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientEnforcesPerRequestTimeout(t *testing.T) {
	client, err := NewRPCClient(RPCClientOptions{
		BaseURL:        testRPCBaseURL,
		TrustDomain:    testRPCTrustDomain,
		RequestTimeout: minimumRPCRequestTimeout,
		Doer: rpcDoerFunc(func(
			request *http.Request,
		) (*http.Response, error) {
			<-request.Context().Done()
			return nil, request.Context().Err()
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	transactionID, _ := ParseTransactionID(testTransactionIDHex)
	_, err = client.ObserveSolidifiedTransfer(
		context.Background(),
		transactionID,
		0,
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v", err)
	}
}

func TestRPCClientRejectsRedirectedOrUnattributedResponse(t *testing.T) {
	tests := map[string]func(*http.Request) *http.Response{
		"redirected": func(request *http.Request) *http.Response {
			other := request.Clone(request.Context())
			other.URL, _ = url.Parse("https://other.example.com/redirect")
			return rpcHTTPResponse(other, http.StatusOK, `{}`)
		},
		"missing request": func(request *http.Request) *http.Response {
			response := rpcHTTPResponse(request, http.StatusOK, `{}`)
			response.Request = nil
			return response
		},
	}
	for name, responseFor := range tests {
		t.Run(name, func(t *testing.T) {
			client, err := NewRPCClient(RPCClientOptions{
				BaseURL:     testRPCBaseURL,
				TrustDomain: testRPCTrustDomain,
				Doer: rpcDoerFunc(func(
					request *http.Request,
				) (*http.Response, error) {
					return responseFor(request), nil
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			transactionID, _ := ParseTransactionID(testTransactionIDHex)
			_, err = client.ObserveSolidifiedTransfer(
				context.Background(),
				transactionID,
				0,
			)
			if !errors.Is(err, ErrInvalidRPCResponse) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func newFixtureRPCClient(
	t *testing.T,
	fixture rpcFixture,
) *RPCClient {
	t.Helper()
	return newSequenceRPCClient(
		t,
		blockJSON(fixture.headNumber, testBlockID(fixture.headNumber, "a"), 0),
		transactionJSON(fixture),
		blockJSON(
			fixture.blockNumber,
			testBlockID(fixture.blockNumber, "b"),
			fixture.blockTimestamp,
		),
	)
}

func newSequenceRPCClient(
	t *testing.T,
	documents ...string,
) *RPCClient {
	t.Helper()
	documents = append([]string{
		blockJSON(
			MainnetCheckpointBlockNumber,
			MainnetCheckpointBlockID,
			MainnetCheckpointTimestampMS,
		),
	}, documents...)
	expectedPaths := []string{
		solidifiedBlockPath,
		solidifiedBlockPath,
		solidifiedTransactionPath,
		solidifiedBlockPath,
	}
	expectedBodies := []string{
		`{"id_or_num":"7000000","detail":false}`,
		`{"detail":false}`,
		`{"value":"` + testTransactionIDHex + `"}`,
		`{"id_or_num":"100","detail":false}`,
	}
	index := 0
	client, err := NewRPCClient(RPCClientOptions{
		BaseURL:     testRPCBaseURL,
		TrustDomain: testRPCTrustDomain,
		Now: func() time.Time {
			return time.UnixMilli(testBlockTimestampMS + 60_000).UTC()
		},
		Doer: rpcDoerFunc(func(
			request *http.Request,
		) (*http.Response, error) {
			if index >= len(documents) {
				t.Fatalf("unexpected request %s", request.URL)
			}
			if request.Method != http.MethodPost ||
				request.URL.Scheme != "https" ||
				request.URL.Host != "tron-a.example.com" ||
				request.URL.Path != expectedPaths[index] {
				t.Fatalf(
					"request %d = %s %s",
					index,
					request.Method,
					request.URL,
				)
			}
			requestBody, readErr := io.ReadAll(request.Body)
			if readErr != nil ||
				string(requestBody) != expectedBodies[index] ||
				request.Header.Get("Accept") != "application/json" ||
				request.Header.Get("Content-Type") != "application/json" {
				t.Fatalf(
					"request %d body/headers = %q, %#v, %v",
					index,
					requestBody,
					request.Header,
					readErr,
				)
			}
			document := documents[index]
			index++
			return rpcHTTPResponse(
				request,
				http.StatusOK,
				document,
			), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func rpcHTTPResponse(
	request *http.Request,
	status int,
	document string,
) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(document)),
		Request:    request,
		Header:     make(http.Header),
	}
}

func blockJSON(
	number uint64,
	hash string,
	timestamp int64,
) string {
	timestampField := ""
	if timestamp > 0 {
		timestampField = fmt.Sprintf(`,"timestamp":%d`, timestamp)
	}
	return fmt.Sprintf(
		`{"blockID":"%s","block_header":{"raw_data":{"number":%d%s}}}`,
		hash,
		number,
		timestampField,
	)
}

func testBlockID(number uint64, suffix string) string {
	return fmt.Sprintf("%016x%s", number, strings.Repeat(suffix, 48))
}

func transactionJSON(fixture rpcFixture) string {
	return fmt.Sprintf(
		`{"id":"%s","blockNumber":%d,"blockTimeStamp":%d,`+
			`"receipt":{"result":"%s"},"log":[%s]}`,
		fixture.transactionID,
		fixture.blockNumber,
		fixture.blockTimestamp,
		fixture.receiptResult,
		transferLogJSON(fixture),
	)
}

func transferLogJSON(fixture rpcFixture) string {
	return fmt.Sprintf(
		`{"address":"%s","topics":["%s","%s","%s"],"data":"%s"}`,
		fixture.eventAddress,
		fixture.eventTopics[0],
		fixture.eventTopics[1],
		fixture.eventTopics[2],
		fixture.eventData,
	)
}
