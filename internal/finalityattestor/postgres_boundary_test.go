package finalityattestor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPostgresRepositoryRejectsInvalidDependenciesAndArguments(t *testing.T) {
	if _, err := NewPostgresRepository(nil); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("NewPostgresRepository(nil) error = %v", err)
	}
	var typedNil *queryerStub
	if _, err := newPostgresRepository(typedNil); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("newPostgresRepository(typed nil) error = %v", err)
	}

	claim := validClaim(t)
	evidence := validEvidence(t, claim)
	repository, err := newPostgresRepository(&queryerStub{})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.CheckBoundary(nil); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("CheckBoundary(nil) error = %v", err)
	}
	invalidClaims := []struct {
		name         string
		ctx          context.Context
		leaseOwner   string
		leaseSeconds int
		limit        int
	}{
		{"nil context", nil, claim.LeaseOwner, 5, 1},
		{"bad owner", context.Background(), "bad", 5, 1},
		{"short lease", context.Background(), claim.LeaseOwner, 4, 1},
		{"long lease", context.Background(), claim.LeaseOwner, 301, 1},
		{"zero limit", context.Background(), claim.LeaseOwner, 5, 0},
		{"large limit", context.Background(), claim.LeaseOwner, 5, 101},
	}
	for _, test := range invalidClaims {
		t.Run("claim "+test.name, func(t *testing.T) {
			if _, err := repository.Claim(
				test.ctx,
				test.leaseOwner,
				test.leaseSeconds,
				test.limit,
			); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("Claim() error = %v", err)
			}
		})
	}

	badClaim := claim
	badClaim.Network = "ETHEREUM"
	if _, err := repository.Ingest(
		context.Background(),
		badClaim,
		evidence,
	); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("Ingest(bad claim) error = %v", err)
	}
	badEvidence := evidence
	badEvidence.TxID = strings.Repeat("f", 64)
	if _, err := repository.Ingest(
		context.Background(),
		claim,
		badEvidence,
	); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("Ingest(bad evidence) error = %v", err)
	}
	if _, err := repository.Ingest(
		nil,
		claim,
		evidence,
	); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("Ingest(nil context) error = %v", err)
	}

	badCompletion := Completion{
		Outcome:   OutcomeTransientFailure,
		ErrorCode: stringPointer("bad code"),
	}
	if _, err := repository.Complete(
		context.Background(),
		claim,
		badCompletion,
	); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("Complete(bad completion) error = %v", err)
	}
}

func TestPostgresBoundaryFailsClosedOnTwoPhaseAndIdentityDrift(
	t *testing.T,
) {
	const login = "w2cpay_finality_operator_a_login"
	tests := []struct {
		name   string
		row    rowStub
		want   error
		secret bool
	}{
		{
			name: "valid",
			row: rowStub{values: []any{
				int32(0), login, login, true,
			}},
		},
		{
			name: "two phase enabled",
			row: rowStub{values: []any{
				int32(1), login, login, true,
			}},
			want: ErrInvalidContract,
		},
		{
			name: "set role",
			row: rowStub{values: []any{
				int32(0), login, "w2cpay_finality_attestor", true,
			}},
			want: ErrInvalidContract,
		},
		{
			name: "capability missing",
			row: rowStub{values: []any{
				int32(0), login, login, false,
			}},
			want: ErrInvalidContract,
		},
		{
			name: "no row",
			row:  rowStub{err: pgx.ErrNoRows},
			want: ErrInvalidContract,
		},
		{
			name: "driver error is redacted",
			row: rowStub{err: errors.New(
				"postgres://boundary-user:secret-password@db/pay",
			)},
			want:   ErrDatabaseUnavailable,
			secret: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &queryerStub{row: test.row}
			repository, err := newPostgresRepository(queryer)
			if err != nil {
				t.Fatal(err)
			}
			err = repository.CheckBoundary(context.Background())
			if !errors.Is(err, test.want) {
				t.Fatalf("CheckBoundary() error = %v, want %v", err, test.want)
			}
			if queryer.rowSQL != boundarySQL || len(queryer.rowArgs) != 0 {
				t.Fatalf(
					"unexpected boundary query: %q %v",
					queryer.rowSQL,
					queryer.rowArgs,
				)
			}
			if test.secret && err != nil &&
				(strings.Contains(err.Error(), "secret") ||
					strings.Contains(err.Error(), "postgres://")) {
				t.Fatalf("boundary error leaked driver text: %v", err)
			}
		})
	}
}

func TestPostgresClaimFailsClosedOnScanAndContractErrors(t *testing.T) {
	claim := validClaim(t)
	tests := []struct {
		name    string
		queryer *queryerStub
		want    error
	}{
		{
			name: "claim no rows contract",
			queryer: &queryerStub{
				queryErr: pgx.ErrNoRows,
			},
			want: ErrInvalidContract,
		},
		{
			name: "scan arity",
			queryer: &queryerStub{
				rows: &rowsStub{values: [][]any{{"too few"}}},
			},
			want: ErrDatabaseUnavailable,
		},
		{
			name: "rows terminal error",
			queryer: &queryerStub{
				rows: &rowsStub{
					err: errors.New("postgres://secret@db"),
				},
			},
			want: ErrDatabaseUnavailable,
		},
		{
			name: "invalid projected claim",
			queryer: &queryerStub{
				rows: &rowsStub{values: [][]any{
					func() []any {
						values := claimScanValues(claim)
						values[20] = "ETHEREUM"
						return values
					}(),
				}},
			},
			want: ErrInvalidContract,
		},
		{
			name: "database exceeded requested limit",
			queryer: &queryerStub{
				rows: &rowsStub{values: [][]any{
					claimScanValues(claim),
					claimScanValues(claim),
				}},
			},
			want: ErrInvalidContract,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository, err := newPostgresRepository(test.queryer)
			if err != nil {
				t.Fatal(err)
			}
			_, err = repository.Claim(
				context.Background(),
				claim.LeaseOwner,
				5,
				1,
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("Claim() error = %v, want %v", err, test.want)
			}
			if test.queryer.rows != nil {
				rows := test.queryer.rows.(*rowsStub)
				if !rows.closed {
					t.Fatal("claim rows were not closed")
				}
			}
			if err != nil &&
				(strings.Contains(err.Error(), "secret") ||
					strings.Contains(err.Error(), "postgres://")) {
				t.Fatalf("database error leaked driver text: %v", err)
			}
		})
	}
}

func TestPostgresDatabaseErrorsHonorContextAndRedactRows(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	queryer := &queryerStub{
		queryErr: errors.New("postgres://user:secret@db/pay"),
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = repository.Claim(
		ctx,
		validClaim(t).LeaseOwner,
		5,
		1,
	)
	if !errors.Is(err, context.Canceled) ||
		strings.Contains(err.Error(), "secret") {
		t.Fatalf("Claim() error = %v", err)
	}
}

func TestPostgresIngestValidatesEveryDatabaseResultShape(t *testing.T) {
	claim := validClaim(t)
	evidence := validEvidence(t, claim)
	validID := "018f47d2-4c5e-7a4b-8c6d-123456789106"
	tests := []struct {
		name   string
		values []any
		want   error
	}{
		{
			"replayed",
			[]any{"REPLAYED", validID, makeNonzeroDigest(0x11)},
			nil,
		},
		{
			"conflict without fingerprint",
			[]any{"CONFLICT", validID, nil},
			nil,
		},
		{
			"conflict with fingerprint",
			[]any{"CONFLICT", validID, makeNonzeroDigest(0x22)},
			nil,
		},
		{
			"stale observation",
			[]any{"STALE_OBSERVATION", nil, nil},
			nil,
		},
		{
			"unknown enum",
			[]any{"SURPRISE", nil, nil},
			ErrInvalidContract,
		},
		{
			"success missing id",
			[]any{"INGESTED", nil, makeNonzeroDigest(0x33)},
			ErrInvalidContract,
		},
		{
			"success bad id",
			[]any{"INGESTED", "bad", makeNonzeroDigest(0x33)},
			ErrInvalidContract,
		},
		{
			"success zero fingerprint",
			[]any{"INGESTED", validID, make([]byte, 32)},
			ErrInvalidContract,
		},
		{
			"conflict malformed fingerprint",
			[]any{"CONFLICT", validID, []byte{1}},
			ErrInvalidContract,
		},
		{
			"stale carries id",
			[]any{"STALE_LEASE", validID, nil},
			ErrInvalidContract,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &queryerStub{
				row: rowStub{values: test.values},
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
			if !errors.Is(err, test.want) {
				t.Fatalf("Ingest() = %+v, %v; want %v", result, err, test.want)
			}
		})
	}
}

func TestPostgresIngestAndCompleteRedactDriverAndNoRowsErrors(t *testing.T) {
	claim := validClaim(t)
	evidence := validEvidence(t, claim)
	tests := []struct {
		name string
		row  rowStub
		call func(*PostgresRepository) error
		want error
	}{
		{
			name: "ingest no rows",
			row:  rowStub{err: pgx.ErrNoRows},
			call: func(repository *PostgresRepository) error {
				_, err := repository.Ingest(
					context.Background(),
					claim,
					evidence,
				)
				return err
			},
			want: ErrInvalidContract,
		},
		{
			name: "ingest driver",
			row: rowStub{err: errors.New(
				"postgres://secret@db/pay",
			)},
			call: func(repository *PostgresRepository) error {
				_, err := repository.Ingest(
					context.Background(),
					claim,
					evidence,
				)
				return err
			},
			want: ErrDatabaseUnavailable,
		},
		{
			name: "complete no rows",
			row:  rowStub{err: pgx.ErrNoRows},
			call: func(repository *PostgresRepository) error {
				_, err := repository.Complete(
					context.Background(),
					claim,
					Completion{Outcome: OutcomeSuccess},
				)
				return err
			},
			want: ErrInvalidContract,
		},
		{
			name: "complete driver",
			row: rowStub{err: errors.New(
				"postgres://secret@db/pay",
			)},
			call: func(repository *PostgresRepository) error {
				_, err := repository.Complete(
					context.Background(),
					claim,
					Completion{Outcome: OutcomeSuccess},
				)
				return err
			},
			want: ErrDatabaseUnavailable,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository, err := newPostgresRepository(
				&queryerStub{row: test.row},
			)
			if err != nil {
				t.Fatal(err)
			}
			err = test.call(repository)
			if !errors.Is(err, test.want) {
				t.Fatalf("operation error = %v, want %v", err, test.want)
			}
			if strings.Contains(err.Error(), "secret") ||
				strings.Contains(err.Error(), "postgres://") {
				t.Fatalf("database error leaked driver text: %v", err)
			}
		})
	}
}

func TestPostgresCompleteValidatesEveryDatabaseResultShape(t *testing.T) {
	claim := validClaim(t)
	now := fixtureNow.Add(time.Minute)
	zero := int32(0)
	one := int32(1)
	healthy := "HEALTHY"
	degraded := "DEGRADED"
	open := "CIRCUIT_OPEN"
	unknown := "UNKNOWN"
	tests := []struct {
		name   string
		values []any
		want   error
	}{
		{"healthy", []any{"COMPLETED", healthy, zero, now}, nil},
		{"degraded", []any{"COMPLETED", degraded, one, now}, nil},
		{"circuit open", []any{"COMPLETED", open, one, now}, nil},
		{"stale lease", []any{"STALE_LEASE", degraded, one, nil}, nil},
		{
			"missing attestation",
			[]any{"MISSING_ATTESTATION", degraded, one, nil},
			nil,
		},
		{"stale config", []any{"STALE_CONFIG", nil, nil, nil}, nil},
		{
			"completed missing status",
			[]any{"COMPLETED", nil, zero, now},
			ErrInvalidContract,
		},
		{
			"completed unknown probe status",
			[]any{"COMPLETED", unknown, zero, now},
			ErrInvalidContract,
		},
		{
			"completed negative failures",
			[]any{"COMPLETED", healthy, int32(-1), now},
			ErrInvalidContract,
		},
		{
			"stale lease next probe",
			[]any{"STALE_LEASE", degraded, one, now},
			ErrInvalidContract,
		},
		{
			"invalid argument carries state",
			[]any{"INVALID_ARGUMENT", healthy, zero, nil},
			ErrInvalidContract,
		},
		{
			"unknown enum",
			[]any{"SURPRISE", nil, nil, nil},
			ErrInvalidContract,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository, err := newPostgresRepository(&queryerStub{
				row: rowStub{values: test.values},
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := repository.Complete(
				context.Background(),
				claim,
				Completion{Outcome: OutcomeSuccess},
			)
			if !errors.Is(err, test.want) {
				t.Fatalf(
					"Complete() = %+v, %v; want %v",
					result,
					err,
					test.want,
				)
			}
		})
	}
}
