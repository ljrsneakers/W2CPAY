package finalityattestor

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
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
	values [][]any
	index  int
	err    error
	closed bool
}

func (rows *rowsStub) Next() bool {
	if rows.index >= len(rows.values) {
		return false
	}
	rows.index++
	return true
}

func (rows *rowsStub) Scan(destinations ...any) error {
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

func TestPostgresRepositoryUsesOnlySecurityDefinerFunctions(t *testing.T) {
	mutation := regexp.MustCompile(
		`(?i)\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\b`,
	)
	for name, statement := range map[string]string{
		"claim":    claimSQL,
		"ingest":   ingestSQL,
		"complete": completeSQL,
	} {
		t.Run(name, func(t *testing.T) {
			if mutation.MatchString(statement) {
				t.Fatalf("statement contains direct DML: %s", statement)
			}
			if !strings.Contains(
				statement,
				"chain."+map[string]string{
					"claim":    "claim_chain_finality_probes_v1",
					"ingest":   "ingest_chain_finality_attestation_v1",
					"complete": "complete_chain_finality_probe_v1",
				}[name],
			) {
				t.Fatalf("unexpected SQL contract: %s", statement)
			}
		})
	}
}

func TestPostgresBoundaryIsReadOnlyAndChecksTwoPhaseInvariant(t *testing.T) {
	mutation := regexp.MustCompile(
		`(?i)\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\b`,
	)
	if mutation.MatchString(boundarySQL) ||
		!strings.Contains(
			boundarySQL,
			"max_prepared_transactions",
		) ||
		!strings.Contains(boundarySQL, "session_user") ||
		!strings.Contains(
			boundarySQL,
			"w2cpay_finality_attestor",
		) {
		t.Fatalf("unexpected boundary SQL: %s", boundarySQL)
	}
}

func TestPostgresRepositoryClaimsStrictProjection(t *testing.T) {
	claim := validClaim(t)
	rows := &rowsStub{values: [][]any{claimScanValues(claim)}}
	queryer := &queryerStub{rows: rows}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := repository.Claim(
		context.Background(),
		claim.LeaseOwner,
		5,
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != 1 ||
		claims[0].LeaseOwner != claim.LeaseOwner ||
		claims[0].EndpointURL != claim.EndpointURL ||
		claims[0].ExpectedNetworkIdentity !=
			claim.ExpectedNetworkIdentity ||
		!rows.closed {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if len(queryer.queryArgs) != 3 ||
		queryer.queryArgs[0] != claim.LeaseOwner ||
		queryer.queryArgs[1] != 5 ||
		queryer.queryArgs[2] != 1 {
		t.Fatalf("unexpected claim arguments: %v", queryer.queryArgs)
	}
}

func TestPostgresRepositoryIngestAndComplete(t *testing.T) {
	claim := validClaim(t)
	evidence := validEvidence(t, claim)
	attestationID := "018f47d2-4c5e-7a4b-8c6d-123456789106"
	queryer := &queryerStub{
		row: rowStub{values: []any{
			"INGESTED",
			attestationID,
			makeNonzeroDigest(0x44),
		}},
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.Ingest(
		context.Background(),
		claim,
		evidence,
	)
	if err != nil ||
		result.Status != "INGESTED" ||
		result.AttestationID == nil ||
		*result.AttestationID != attestationID ||
		len(queryer.rowArgs) != 26 ||
		queryer.rowArgs[0] != claim.BlockchainTransactionID ||
		queryer.rowArgs[2] != claim.LeaseOwner ||
		queryer.rowArgs[4] != evidence.ExternalAttestationID ||
		queryer.rowArgs[25] != evidence.ObservedAt.UTC() {
		t.Fatalf(
			"Ingest()=%+v,%v args=%v",
			result,
			err,
			queryer.rowArgs,
		)
	}

	queryer.row = rowStub{values: []any{
		"COMPLETED",
		"HEALTHY",
		int32(0),
		fixtureNow.Add(time.Minute),
	}}
	completed, err := repository.Complete(
		context.Background(),
		claim,
		Completion{
			Outcome: OutcomeSuccess,
			Latency: 1500 * time.Microsecond,
		},
	)
	if err != nil ||
		completed.Status != "COMPLETED" ||
		len(queryer.rowArgs) != 7 ||
		queryer.rowArgs[4] != string(OutcomeSuccess) ||
		queryer.rowArgs[6] != 2 {
		t.Fatalf(
			"Complete()=%+v,%v args=%v",
			completed,
			err,
			queryer.rowArgs,
		)
	}
}

func TestPostgresRepositoryRedactsDriverErrors(t *testing.T) {
	queryer := &queryerStub{
		queryErr: errors.New(
			"postgres://secret-user:secret-password@db.example/pay",
		),
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = repository.Claim(
		context.Background(),
		validClaim(t).LeaseOwner,
		5,
		1,
	)
	if !errors.Is(err, ErrDatabaseUnavailable) ||
		strings.Contains(err.Error(), "secret") ||
		strings.Contains(err.Error(), "postgres://") {
		t.Fatalf("driver error was not redacted: %v", err)
	}
}

func claimScanValues(claim Claim) []any {
	return []any{
		claim.BlockchainTransactionID,
		claim.ProviderGroupID,
		claim.ProviderGroupVersion,
		claim.TrustDomain,
		claim.ProviderID,
		claim.ProviderVersion,
		claim.EndpointID,
		claim.EndpointVersion,
		claim.EndpointURL,
		int32(claim.ConnectTimeout / time.Millisecond),
		int32(claim.RequestTimeout / time.Millisecond),
		claim.MaxResponseBytes,
		claim.MaxRedirects,
		claim.AuthScheme,
		nil,
		nil,
		claim.PolicyVersion,
		int32(claim.AttestationMaxAge / time.Second),
		int32(claim.MaxFutureSkew / time.Second),
		claim.NotFoundMarginBlocks,
		claim.Network,
		claim.ChainID,
		claim.ExpectedNetworkIdentity,
		claim.TxID,
		claim.EventIndex,
		claim.BlockNumber,
		claim.BlockHash,
		claim.BlockTimestamp,
		claim.TokenContract,
		append([]byte(nil), claim.TokenContractCanonical...),
		append([]byte(nil), claim.FromAddressCanonical...),
		append([]byte(nil), claim.ToAddressCanonical...),
		claim.AmountAtomic,
		claim.LeaseGeneration,
		claim.LeaseExpiresAt,
	}
}
