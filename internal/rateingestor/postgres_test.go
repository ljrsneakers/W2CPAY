package rateingestor

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

type queryerStub struct {
	rows      postgresRows
	queryErr  error
	row       postgresRow
	querySQL  string
	queryArgs []any
	rowSQL    string
	rowArgs   []any
}

func (stub *queryerStub) Query(
	_ context.Context,
	query string,
	arguments ...any,
) (postgresRows, error) {
	stub.querySQL = query
	stub.queryArgs = append([]any(nil), arguments...)
	return stub.rows, stub.queryErr
}

func (stub *queryerStub) QueryRow(
	_ context.Context,
	query string,
	arguments ...any,
) postgresRow {
	stub.rowSQL = query
	stub.rowArgs = append([]any(nil), arguments...)
	return stub.row
}

type rowsStub struct {
	values  [][]any
	index   int
	err     error
	scanErr error
	closed  bool
}

func (rows *rowsStub) Next() bool {
	if rows.index >= len(rows.values) {
		return false
	}
	rows.index++
	return true
}

func (rows *rowsStub) Scan(destinations ...any) error {
	if rows.scanErr != nil {
		return rows.scanErr
	}
	return assignScan(rows.values[rows.index-1], destinations)
}

func (rows *rowsStub) Err() error {
	return rows.err
}

func (rows *rowsStub) Close() {
	rows.closed = true
}

type rowStub struct {
	values []any
	err    error
}

func (row rowStub) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	return assignScan(row.values, destinations)
}

func assignScan(values []any, destinations []any) error {
	if len(values) != len(destinations) {
		return errors.New("scan arity mismatch")
	}
	for index, value := range values {
		destination := reflect.ValueOf(destinations[index])
		if destination.Kind() != reflect.Pointer ||
			destination.IsNil() {
			return errors.New("invalid scan destination")
		}
		target := destination.Elem()
		if value == nil {
			target.SetZero()
			continue
		}
		source := reflect.ValueOf(value)
		if target.Kind() == reflect.Pointer {
			element := reflect.New(target.Type().Elem())
			if !source.Type().AssignableTo(element.Elem().Type()) {
				return errors.New("incompatible nullable scan value")
			}
			element.Elem().Set(source)
			target.Set(element)
			continue
		}
		if !source.Type().AssignableTo(target.Type()) {
			return errors.New("incompatible scan value")
		}
		target.Set(source)
	}
	return nil
}

func TestPostgresRepositoryClaimsAndScansProjection(t *testing.T) {
	now := time.Now().UTC().Round(0)
	rows := &rowsStub{values: [][]any{claimScanValues(now)}}
	queryer := &queryerStub{rows: rows}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatalf("newPostgresRepository() error = %v", err)
	}
	leaseOwner := "018f47d2-4c5e-4a4b-8c6d-123456789005"
	claims, err := repository.Claim(
		context.Background(),
		leaseOwner,
		5,
		1,
	)
	if err != nil {
		t.Fatalf("Claim() error = %v", err)
	}
	if len(claims) != 1 ||
		claims[0].LeaseOwner != leaseOwner ||
		claims[0].PollInterval != 10*time.Second ||
		claims[0].ConnectTimeout != time.Second ||
		claims[0].RequestTimeout != 2*time.Second ||
		claims[0].MaxObservationAge != time.Minute ||
		claims[0].MaxFutureSkew != 30*time.Second ||
		claims[0].MaxValidity != 30*time.Second ||
		claims[0].EndpointURI == nil ||
		*claims[0].EndpointURI !=
			"https://api.exchange.coinbase.com/products" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if len(queryer.queryArgs) != 3 ||
		queryer.queryArgs[0] != leaseOwner ||
		queryer.queryArgs[1] != 5 ||
		queryer.queryArgs[2] != 1 ||
		!rows.closed {
		t.Fatalf(
			"query contract args=%v closed=%t",
			queryer.queryArgs,
			rows.closed,
		)
	}
}

func TestPostgresRepositoryClaimFailurePaths(t *testing.T) {
	validOwner := "018f47d2-4c5e-4a4b-8c6d-123456789005"
	for name, queryer := range map[string]*queryerStub{
		"query": {
			queryErr: errors.New("database unavailable"),
		},
		"scan": {
			rows: &rowsStub{
				values:  [][]any{claimScanValues(time.Now())},
				scanErr: errors.New("scan failed"),
			},
		},
		"rows": {
			rows: &rowsStub{err: errors.New("rows failed")},
		},
		"too many": {
			rows: &rowsStub{values: [][]any{
				claimScanValues(time.Now()),
				claimScanValues(time.Now()),
			}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			repository, err := newPostgresRepository(queryer)
			if err != nil {
				t.Fatalf("new repository: %v", err)
			}
			_, err = repository.Claim(
				context.Background(),
				validOwner,
				5,
				1,
			)
			if err == nil {
				t.Fatal("expected Claim() failure")
			}
		})
	}

	repository, err := newPostgresRepository(&queryerStub{})
	if err != nil {
		t.Fatalf("new repository: %v", err)
	}
	for _, command := range []struct {
		owner string
		lease int
		limit int
	}{
		{"bad", 5, 1},
		{validOwner, 4, 1},
		{validOwner, 301, 1},
		{validOwner, 5, 0},
		{validOwner, 5, 101},
	} {
		if _, err := repository.Claim(
			context.Background(),
			command.owner,
			command.lease,
			command.limit,
		); !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf("invalid command accepted: %+v, %v", command, err)
		}
	}
}

func TestPostgresRepositoryIngestAndComplete(t *testing.T) {
	claim := validTestClaim()
	sample := validTestSample()
	observationID := "018f47d2-4c5e-7a4b-8c6d-123456789006"
	queryer := &queryerStub{
		row: rowStub{values: []any{
			"INGESTED",
			observationID,
			false,
			make([]byte, 32),
		}},
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatalf("new repository: %v", err)
	}
	result, err := repository.Ingest(
		context.Background(),
		claim,
		sample,
	)
	if err != nil || result.Status != "INGESTED" ||
		result.ObservationID == nil ||
		*result.ObservationID != observationID ||
		len(queryer.rowArgs) != 13 ||
		queryer.rowArgs[6] != claim.LeaseOwner ||
		queryer.rowArgs[9] != sample.Rate ||
		queryer.rowArgs[12] != string(sample.EvidenceJSON) {
		t.Fatalf(
			"Ingest()=%+v,%v args=%v",
			result,
			err,
			queryer.rowArgs,
		)
	}

	sourceStatus := "HEALTHY"
	failures := int32(0)
	nextPoll := time.Now().UTC()
	queryer.row = rowStub{values: []any{
		"COMPLETED",
		sourceStatus,
		failures,
		nextPoll,
	}}
	completed, err := repository.Complete(
		context.Background(),
		claim,
		Completion{
			Outcome: OutcomeSuccess,
			Latency: 1500 * time.Microsecond,
		},
	)
	if err != nil || completed.Status != "COMPLETED" ||
		len(queryer.rowArgs) != 8 ||
		queryer.rowArgs[4] != string(OutcomeSuccess) ||
		queryer.rowArgs[7] != 2 {
		t.Fatalf(
			"Complete()=%+v,%v args=%v",
			completed,
			err,
			queryer.rowArgs,
		)
	}
}

func TestPostgresResultContracts(t *testing.T) {
	id := "018f47d2-4c5e-7a4b-8c6d-123456789006"
	hash := make([]byte, 32)
	for _, result := range []IngestResult{
		{
			Status:         "INGESTED",
			ObservationID:  &id,
			EvidenceSHA256: hash,
		},
		{
			Status:         "REPLAYED",
			ObservationID:  &id,
			Replayed:       true,
			EvidenceSHA256: hash,
		},
		{
			Status:         "CONFLICT",
			ObservationID:  &id,
			EvidenceSHA256: hash,
		},
		{Status: "INVALID_ARGUMENT"},
		{Status: "INELIGIBLE", EvidenceSHA256: hash},
		{
			Status:         "INELIGIBLE",
			ObservationID:  &id,
			EvidenceSHA256: hash,
		},
		{Status: "STALE", EvidenceSHA256: hash},
		{Status: "STALE_LEASE", EvidenceSHA256: hash},
	} {
		if !validIngestResult(result) {
			t.Fatalf("valid ingest result rejected: %+v", result)
		}
	}
	for _, result := range []IngestResult{
		{Status: "UNKNOWN"},
		{Status: "INGESTED", ObservationID: &id},
		{
			Status:         "REPLAYED",
			ObservationID:  &id,
			EvidenceSHA256: hash,
		},
	} {
		if validIngestResult(result) {
			t.Fatalf("invalid ingest result accepted: %+v", result)
		}
	}

	healthy := "HEALTHY"
	degraded := "DEGRADED"
	open := "CIRCUIT_OPEN"
	failures := int32(0)
	nextPoll := time.Now()
	for _, status := range []*string{&healthy, &degraded, &open} {
		if !validCompleteResult(CompleteResult{
			Status:              "COMPLETED",
			SourceStatus:        status,
			ConsecutiveFailures: &failures,
			NextPollAt:          &nextPoll,
		}) {
			t.Fatalf("valid completion rejected: %s", *status)
		}
	}
	if !validCompleteResult(CompleteResult{Status: "STALE_CONFIG"}) ||
		!validCompleteResult(CompleteResult{
			Status:              "STALE_LEASE",
			SourceStatus:        &healthy,
			ConsecutiveFailures: &failures,
		}) ||
		!validCompleteResult(CompleteResult{Status: "INVALID_ARGUMENT"}) ||
		validCompleteResult(CompleteResult{Status: "UNKNOWN"}) {
		t.Fatal("completion status contract mismatch")
	}
}

func TestCompletionValidationAndDatabaseErrors(t *testing.T) {
	code := "HTTP_503"
	status := 503
	for _, completion := range []Completion{
		{Outcome: OutcomeSuccess},
		{Outcome: OutcomeSuccess, HTTPStatus: intPointer(200)},
		{
			Outcome:    OutcomeTransientFailure,
			ErrorCode:  &code,
			HTTPStatus: &status,
		},
		{Outcome: OutcomePermanentFailure, ErrorCode: &code},
	} {
		if !validCompletion(completion) {
			t.Fatalf("valid completion rejected: %+v", completion)
		}
	}
	for _, completion := range []Completion{
		{Outcome: OutcomeSuccess, ErrorCode: &code},
		{Outcome: OutcomeTransientFailure},
		{Outcome: "OTHER", ErrorCode: &code},
		{Outcome: OutcomePermanentFailure, ErrorCode: stringPointer("bad code")},
		{Outcome: OutcomeSuccess, Latency: -time.Second},
	} {
		if validCompletion(completion) {
			t.Fatalf("invalid completion accepted: %+v", completion)
		}
	}
	if durationMilliseconds(0) != 0 ||
		durationMilliseconds(time.Microsecond) != 1 ||
		durationMilliseconds(11*time.Minute) != 600000 {
		t.Fatal("duration millisecond bounds are incorrect")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(
		databaseError(canceled, "test", errors.New("secret")),
		context.Canceled,
	) {
		t.Fatal("context cancellation was not preserved")
	}
}

func claimScanValues(now time.Time) []any {
	return []any{
		"018f47d2-4c5e-7a4b-8c6d-123456789001",
		int32(1),
		"018f47d2-4c5e-7a4b-8c6d-123456789002",
		int32(1),
		"COINBASE_EXCHANGE",
		"MARKET_API",
		"coinbase.com",
		[]byte(`{}`),
		"018f47d2-4c5e-7a4b-8c6d-123456789003",
		int32(1),
		"USDT_USD",
		"HTTPS_JSON",
		"https://api.exchange.coinbase.com/products",
		"NONE",
		nil,
		nil,
		[]byte(`{}`),
		"018f47d2-4c5e-7a4b-8c6d-123456789004",
		int32(1),
		"USD",
		"FIAT",
		"TRON",
		"mainnet",
		"USDT",
		"TRC20",
		OfficialTRONUSDTContract,
		int16(6),
		"PRICING_UNITS_PER_PAYMENT_UNIT",
		"COINBASE",
		[]byte(`{"product_id":"USDT-USD"}`),
		int32(10),
		int32(1000),
		int32(2000),
		16 << 10,
		int16(0),
		int32(60),
		int32(30),
		int32(30),
		nil,
		int64(1),
		now.Add(time.Minute).UTC().Round(0),
	}
}

func intPointer(value int) *int {
	return &value
}

func stringPointer(value string) *string {
	return &value
}
