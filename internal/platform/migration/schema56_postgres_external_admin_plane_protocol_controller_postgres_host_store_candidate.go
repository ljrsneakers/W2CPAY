package migration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"math"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller PostgreSQL host store candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneProtocolControllerHostAcquireChangeSQLCandidate = `
SELECT w2cpay_schema56_controller.host_acquire_change_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bigint,
    $5::bytea, $6::bytea, $7::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerHostRecordCredentialSQLCandidate = `
SELECT w2cpay_schema56_controller.host_record_credential_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bytea, $5::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerHostRecordAdmissionSQLCandidate = `
SELECT w2cpay_schema56_controller.host_record_admission_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bytea, $5::bytea, $6::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerHostReleaseChangeSQLCandidate = `
SELECT w2cpay_schema56_controller.host_release_change_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::boolean, $5::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerHostLockChangeSQLCandidate = `
SELECT w2cpay_schema56_controller.host_lock_change_v1(
    $1::bytea, $2::bytea, $3::bytea
)`
	schema56PostgresExternalAdminPlaneProtocolControllerHostAcquireCrashSQLCandidate = `
SELECT w2cpay_schema56_controller.host_acquire_crash_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bigint,
    $5::bytea, $6::bytea, $7::bytea, $8::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerHostReleaseCrashSQLCandidate = `
SELECT w2cpay_schema56_controller.host_release_crash_v1(
    $1::bytea, $2::bytea, $3::bytea, $4::bigint
)`
	schema56PostgresExternalAdminPlaneProtocolControllerHostInspectSQLCandidate = `
SELECT selector_raw, authority_state, active_lease_id, active_owner_id,
       active_stopped_sha256, last_crash_epoch,
       credential_fence_sha256, hba_fence_sha256
FROM w2cpay_schema56_controller.host_inspect_v1($1::bytea)`
)

// The raw token never enters PostgreSQL. Only its SHA-256 digest is persisted
// and compared by the fixed SECURITY DEFINER functions.
type schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate struct {
	raw [sha256.Size]byte
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate struct {
	selector              schema56PostgresExternalAdminPlaneSelector
	authorityState        string
	activeLeaseID         [sha256.Size]byte
	activeOwnerID         [sha256.Size]byte
	activeStoppedSHA256   [sha256.Size]byte
	lastCrashEpoch        uint64
	credentialFenceSHA256 [sha256.Size]byte
	hbaFenceSHA256        [sha256.Size]byte
}

type schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate struct {
	database                *sql.DB
	externalAuthoritySHA256 [sha256.Size]byte
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate(
	database *sql.DB,
	externalAuthoritySHA256 [sha256.Size]byte,
) (*schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate, error) {
	if database == nil || externalAuthoritySHA256 == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate{
		database: database, externalAuthoritySHA256: externalAuthoritySHA256,
	}, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerNewHostTokenCandidate() (
	schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	error,
) {
	var token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate
	if _, err := rand.Read(token.raw[:]); err != nil || token.raw == ([sha256.Size]byte{}) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return token, nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) acquireChange(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	leaseID [sha256.Size]byte,
) error {
	selectorRaw, selectorSHA, tokenSHA, err := store.material(ctx, selector, token)
	if err != nil || leaseID == ([sha256.Size]byte{}) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return store.executeBoolean(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAcquireChangeSQLCandidate,
		store.externalAuthoritySHA256[:], selectorSHA[:], selectorRaw, int64(selector.generation),
		tokenSHA[:], leaseID[:], time.Now().UTC().Unix(),
	)
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) recordCredential(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	leaseID [sha256.Size]byte,
	receiptSHA256 [sha256.Size]byte,
) error {
	tokenSHA, err := store.token(ctx, token)
	if err != nil || leaseID == ([sha256.Size]byte{}) || receiptSHA256 == ([sha256.Size]byte{}) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return store.executeBoolean(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerHostRecordCredentialSQLCandidate,
		store.externalAuthoritySHA256[:], tokenSHA[:], leaseID[:], receiptSHA256[:],
		time.Now().UTC().Unix(),
	)
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) recordAdmission(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	leaseID [sha256.Size]byte,
	credentialSHA256 [sha256.Size]byte,
	hbaSHA256 [sha256.Size]byte,
) error {
	tokenSHA, err := store.token(ctx, token)
	if err != nil || leaseID == ([sha256.Size]byte{}) ||
		credentialSHA256 == ([sha256.Size]byte{}) || hbaSHA256 == ([sha256.Size]byte{}) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return store.executeBoolean(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerHostRecordAdmissionSQLCandidate,
		store.externalAuthoritySHA256[:], tokenSHA[:], leaseID[:],
		credentialSHA256[:], hbaSHA256[:], time.Now().UTC().Unix(),
	)
}

// withCredentialEffect keeps the durable authority row locked from the exact
// token check through the bounded host effect and receipt commit. A crash
// takeover therefore cannot cross the check/effect boundary.
func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) withCredentialEffect(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	leaseID [sha256.Size]byte,
	effect func(context.Context) ([sha256.Size]byte, error),
) error {
	if effect == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return store.withLockedChange(ctx, token, leaseID, func(
		transaction *sql.Tx,
	) error {
		receiptSHA256, err := effect(ctx)
		if err != nil || receiptSHA256 == ([sha256.Size]byte{}) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
		}
		tokenSHA := sha256.Sum256(token.raw[:])
		var accepted bool
		err = transaction.QueryRowContext(ctx,
			schema56PostgresExternalAdminPlaneProtocolControllerHostRecordCredentialSQLCandidate,
			store.externalAuthoritySHA256[:], tokenSHA[:], leaseID[:], receiptSHA256[:],
			time.Now().UTC().Unix(),
		).Scan(&accepted)
		if err != nil || !accepted {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
		}
		return nil
	})
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) withAdmissionEffect(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	leaseID [sha256.Size]byte,
	credentialSHA256 [sha256.Size]byte,
	effect func(context.Context) ([sha256.Size]byte, error),
) error {
	if credentialSHA256 == ([sha256.Size]byte{}) || effect == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return store.withLockedChange(ctx, token, leaseID, func(
		transaction *sql.Tx,
	) error {
		hbaSHA256, err := effect(ctx)
		if err != nil || hbaSHA256 == ([sha256.Size]byte{}) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
		}
		tokenSHA := sha256.Sum256(token.raw[:])
		var accepted bool
		err = transaction.QueryRowContext(ctx,
			schema56PostgresExternalAdminPlaneProtocolControllerHostRecordAdmissionSQLCandidate,
			store.externalAuthoritySHA256[:], tokenSHA[:], leaseID[:],
			credentialSHA256[:], hbaSHA256[:], time.Now().UTC().Unix(),
		).Scan(&accepted)
		if err != nil || !accepted {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
		}
		return nil
	})
}

// withPasswordNullAttestation keeps the durable change row locked while the
// root-owned host agent reads pg_authid. The attestation is read-only, so no
// additional controller state is committed; the active token and lease remain
// protected across the complete check/read boundary.
func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) withPasswordNullAttestation(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	leaseID [sha256.Size]byte,
	effect func(context.Context) error,
) error {
	if effect == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return store.withLockedChange(ctx, token, leaseID, func(*sql.Tx) error {
		return effect(ctx)
	})
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) withLockedChange(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	leaseID [sha256.Size]byte,
	effect func(*sql.Tx) error,
) error {
	tokenSHA, err := store.token(ctx, token)
	if err != nil || leaseID == ([sha256.Size]byte{}) || effect == nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	defer transaction.Rollback()
	var locked bool
	err = transaction.QueryRowContext(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerHostLockChangeSQLCandidate,
		store.externalAuthoritySHA256[:], tokenSHA[:], leaseID[:],
	).Scan(&locked)
	if err != nil || !locked || effect(transaction) != nil || transaction.Commit() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) releaseChange(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	leaseID [sha256.Size]byte,
	requireComplete bool,
) error {
	tokenSHA, err := store.token(ctx, token)
	if err != nil || leaseID == ([sha256.Size]byte{}) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return store.executeBoolean(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerHostReleaseChangeSQLCandidate,
		store.externalAuthoritySHA256[:], tokenSHA[:], leaseID[:], requireComplete,
		time.Now().UTC().Unix(),
	)
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) acquireCrash(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	ownerID [sha256.Size]byte,
	stoppedSHA256 [sha256.Size]byte,
) (uint64, error) {
	selectorRaw, selectorSHA, tokenSHA, err := store.material(ctx, selector, token)
	if err != nil || ownerID == ([sha256.Size]byte{}) || stoppedSHA256 == ([sha256.Size]byte{}) {
		return 0, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return 0, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	defer transaction.Rollback()
	var epoch int64
	err = transaction.QueryRowContext(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAcquireCrashSQLCandidate,
		store.externalAuthoritySHA256[:], selectorSHA[:], selectorRaw, int64(selector.generation),
		tokenSHA[:], ownerID[:], stoppedSHA256[:], time.Now().UTC().Unix(),
	).Scan(&epoch)
	if err != nil || epoch <= 0 || transaction.Commit() != nil {
		return 0, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return uint64(epoch), nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) releaseCrash(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
	ownerID [sha256.Size]byte,
) error {
	tokenSHA, err := store.token(ctx, token)
	if err != nil || ownerID == ([sha256.Size]byte{}) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return store.executeBoolean(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerHostReleaseCrashSQLCandidate,
		store.externalAuthoritySHA256[:], tokenSHA[:], ownerID[:], time.Now().UTC().Unix(),
	)
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) inspect(
	ctx context.Context,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate, bool, error) {
	if !store.validContext(ctx) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead, ReadOnly: true,
	})
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	defer transaction.Rollback()
	var row schema56PostgresExternalAdminPlaneProtocolControllerHostRowCandidate
	err = transaction.QueryRowContext(ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerHostInspectSQLCandidate,
		store.externalAuthoritySHA256[:],
	).Scan(
		&row.selectorRaw, &row.authorityState, &row.activeLeaseID, &row.activeOwnerID,
		&row.activeStoppedSHA256, &row.lastCrashEpoch,
		&row.credentialFenceSHA256, &row.hbaFenceSHA256,
	)
	if errors.Is(err, sql.ErrNoRows) {
		if transaction.Commit() != nil {
			return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{}, false,
				errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
		}
		return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{}, false, nil
	}
	if err != nil || transaction.Commit() != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{}, false,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	snapshot, err := schema56PostgresExternalAdminPlaneProtocolControllerHostDecodeRowCandidate(row)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{}, false, err
	}
	return snapshot, true, nil
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostRowCandidate struct {
	selectorRaw           []byte
	authorityState        string
	activeLeaseID         []byte
	activeOwnerID         []byte
	activeStoppedSHA256   []byte
	lastCrashEpoch        int64
	credentialFenceSHA256 []byte
	hbaFenceSHA256        []byte
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostDecodeRowCandidate(
	row schema56PostgresExternalAdminPlaneProtocolControllerHostRowCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate, error) {
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(row.selectorRaw)
	if err != nil || row.lastCrashEpoch < 0 {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	snapshot := schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{
		selector: selector, authorityState: row.authorityState, lastCrashEpoch: uint64(row.lastCrashEpoch),
	}
	copyDigest := func(destination *[sha256.Size]byte, source []byte) bool {
		if len(source) == 0 {
			return true
		}
		if len(source) != sha256.Size {
			return false
		}
		copy(destination[:], source)
		return true
	}
	if !copyDigest(&snapshot.activeLeaseID, row.activeLeaseID) ||
		!copyDigest(&snapshot.activeOwnerID, row.activeOwnerID) ||
		!copyDigest(&snapshot.activeStoppedSHA256, row.activeStoppedSHA256) ||
		!copyDigest(&snapshot.credentialFenceSHA256, row.credentialFenceSHA256) ||
		!copyDigest(&snapshot.hbaFenceSHA256, row.hbaFenceSHA256) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	switch snapshot.authorityState {
	case "IDLE_CLOSED":
		if snapshot.activeLeaseID != ([sha256.Size]byte{}) ||
			snapshot.activeOwnerID != ([sha256.Size]byte{}) ||
			snapshot.activeStoppedSHA256 != ([sha256.Size]byte{}) ||
			snapshot.credentialFenceSHA256 != ([sha256.Size]byte{}) ||
			snapshot.hbaFenceSHA256 != ([sha256.Size]byte{}) {
			return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
		}
	case "CHANGE_HELD":
		if snapshot.activeLeaseID == ([sha256.Size]byte{}) ||
			snapshot.activeOwnerID != ([sha256.Size]byte{}) ||
			snapshot.activeStoppedSHA256 != ([sha256.Size]byte{}) ||
			(snapshot.hbaFenceSHA256 != ([sha256.Size]byte{}) &&
				snapshot.credentialFenceSHA256 == ([sha256.Size]byte{})) {
			return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
		}
	case "CRASH_HELD":
		if snapshot.activeLeaseID != ([sha256.Size]byte{}) ||
			snapshot.activeOwnerID == ([sha256.Size]byte{}) ||
			snapshot.activeStoppedSHA256 == ([sha256.Size]byte{}) ||
			snapshot.credentialFenceSHA256 != ([sha256.Size]byte{}) ||
			snapshot.hbaFenceSHA256 != ([sha256.Size]byte{}) {
			return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
		}
	default:
		return schema56PostgresExternalAdminPlaneProtocolControllerHostSnapshotCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return snapshot, nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) material(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
) ([]byte, [sha256.Size]byte, [sha256.Size]byte, error) {
	if !store.validContext(ctx) || selector.generation > math.MaxInt64 {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	tokenSHA, err := store.token(ctx, token)
	if err != nil {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, err
	}
	return selectorRaw, sha256.Sum256(selectorRaw), tokenSHA, nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) token(
	ctx context.Context,
	token schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate,
) ([sha256.Size]byte, error) {
	if !store.validContext(ctx) || token.raw == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return sha256.Sum256(token.raw[:]), nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) executeBoolean(
	ctx context.Context,
	query string,
	arguments ...any,
) error {
	if !store.validContext(ctx) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	transaction, err := store.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	defer transaction.Rollback()
	var accepted bool
	if err := transaction.QueryRowContext(ctx, query, arguments...).Scan(&accepted); err != nil ||
		!accepted || transaction.Commit() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate
	}
	return nil
}

func (store *schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) validContext(
	ctx context.Context,
) bool {
	return store != nil && store.database != nil &&
		store.externalAuthoritySHA256 != ([sha256.Size]byte{}) && ctx != nil && ctx.Err() == nil
}
