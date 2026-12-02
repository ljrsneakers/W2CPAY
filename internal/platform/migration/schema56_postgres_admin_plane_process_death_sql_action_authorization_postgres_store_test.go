package migration

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStoreRefusesInvalidConstructionAndRequestShapes(t *testing.T) {
	t.Parallel()
	consumer := sha256.Sum256([]byte("sql-action-store-consumer"))
	external := sha256.Sum256([]byte("sql-action-store-external"))
	if _, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore(nil, consumer, external); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore) {
		t.Fatalf("nil database = %v", err)
	}
	if _, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore(&sql.DB{}, consumer, consumer); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationPostgresStore) {
		t.Fatalf("reused consumer/external principal = %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request := schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest{
		selectorSHA256:       sha256.Sum256([]byte("selector")),
		stoppedReceiptSHA256: sha256.Sum256([]byte("stopped")),
		manifestSHA256:       sha256.Sum256([]byte("manifest")),
		observationSHA256:    sha256.Sum256([]byte("observation")),
		action:               schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55,
		requestID:            sha256.Sum256([]byte("request")), nonce: sha256.Sum256([]byte("nonce")),
		requesterPrincipalSHA256: sha256.Sum256([]byte("requester")),
		requestedAtUnix:          uint64(now.Unix()), expiresAtUnix: uint64(now.Add(90 * time.Second).Unix()),
	}
	request.factsSHA256 = schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestSHA256(request)
	if err := schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationRequestShape(request, now); err != nil {
		t.Fatalf("valid request shape = %v", err)
	}
	for _, mutate := range []func(*schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest){
		func(value *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest) {
			value.observationSHA256 = [sha256.Size]byte{}
		},
		func(value *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest) { value.action = 0 },
		func(value *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest) { value.action = 4 },
		func(value *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest) { value.nonce[0] ^= 1 },
		func(value *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest) {
			value.expiresAtUnix = value.requestedAtUnix + 121
		},
	} {
		tampered := request
		mutate(&tampered)
		if schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationRequestShape(tampered, now) == nil {
			t.Fatalf("tampered request shape accepted: %#v", tampered)
		}
	}
	if schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationRequestShape(request, now.Add(90*time.Second)) == nil {
		t.Fatal("expired request shape accepted")
	}
}
