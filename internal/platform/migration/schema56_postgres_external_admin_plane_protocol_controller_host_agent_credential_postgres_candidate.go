package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate struct {
	role     string
	password []byte
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSourceCandidate interface {
	loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialsCandidate(
		context.Context,
	) ([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate, error)
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate struct {
	databaseConfig *pgx.ConnConfig
	source         schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSourceCandidate
}

var _ schema56PostgresExternalAdminPlaneCredentialFencer = (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate(
	databaseConfig *pgx.ConnConfig,
	source schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSourceCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate, error) {
	if databaseConfig == nil || databaseConfig.User == "" || databaseConfig.Database == "" ||
		schema56PostgresExternalAdminPlaneNilInterface(source) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	config := databaseConfig.Copy()
	config.StatementCacheCapacity = 0
	config.DescriptionCacheCapacity = 0
	config.DefaultQueryExecMode = pgx.QueryExecModeExec
	config.RuntimeParams = map[string]string{
		"application_name": "w2cpay/schema56-host-agent-credential-candidate",
		"search_path":      "pg_catalog",
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate{
		databaseConfig: config,
		source:         source,
	}, nil
}

func (fencer *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if fencer == nil || fencer.databaseConfig == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(fencer.source) || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	connection, err := pgx.ConnectConfig(ctx, fencer.databaseConfig.Copy())
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer connection.Close(context.Background())
	return fencer.fenceExactCredentialSetOnConnectionCandidate(
		ctx, selector, evidence, connection,
	)
}

// The root host actuator uses this narrow form to keep the already-attested
// administrator backend alive after the credential transaction. PostgreSQL
// refuses every fresh connection once the exact four-database admission fence
// commits, so the later password-NULL proof must reuse this pre-fence backend.
// The ordinary fencer above retains its one-operation ownership semantics.
func (fencer *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate) fenceExactCredentialSetOnConnectionCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	connection *pgx.Conn,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if fencer == nil || fencer.databaseConfig == nil || connection == nil || connection.IsClosed() ||
		schema56PostgresExternalAdminPlaneNilInterface(fencer.source) || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	credentials, err := fencer.source.loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialsCandidate(ctx)
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(credentials)
	credentials, err = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(credentials)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(credentials) != selector.credentialSetSHA256 {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	for _, credential := range credentials {
		if credential.role == fencer.databaseConfig.User {
			return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestCredentialConnectionCandidate(
		ctx, connection, selector, fencer.databaseConfig.User,
	) != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	committed := false
	defer func() {
		if !committed {
			_ = transaction.Rollback(context.Background())
		}
	}()
	if _, err = transaction.Exec(ctx, `SET LOCAL synchronous_commit = 'on'`); err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if _, err = transaction.Exec(ctx, `SET LOCAL password_encryption = 'scram-sha-256'`); err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	for _, credential := range credentials {
		var exists bool
		if transaction.QueryRow(ctx, `
SELECT count(*) = 1
FROM pg_catalog.pg_roles
WHERE rolname = $1
`, credential.role).Scan(&exists) != nil || !exists {
			return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		var statement string
		if transaction.QueryRow(
			ctx,
			`SELECT pg_catalog.format('ALTER ROLE %I NOLOGIN PASSWORD %L', $1::text, $2::text)`,
			credential.role,
			string(credential.password),
		).Scan(&statement) != nil || statement == "" {
			return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		if _, err = transaction.Exec(ctx, statement); err != nil {
			return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	roles := make([]string, len(credentials))
	for index := range credentials {
		roles[index] = credentials[index].role
	}
	if _, err = transaction.Exec(ctx, `
SELECT pg_catalog.pg_terminate_backend(activity.pid)
FROM pg_catalog.pg_stat_activity AS activity
WHERE activity.usename = ANY($1::text[])
  AND activity.pid <> pg_catalog.pg_backend_pid()
  AND activity.backend_type = 'client backend'
`, roles); err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if err = transaction.Commit(ctx); err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	committed = true
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentVerifyCredentialFenceCandidate(
		ctx, connection, roles,
	) != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	receipt := schema56PostgresExternalAdminPlaneCredentialFenceReceipt{
		deploymentRootSHA256: evidence.deploymentRootSHA256,
		clusterSystemID:      evidence.clusterSystemID,
		targetDatabaseOID:    evidence.targetDatabaseOID,
		targetDatabaseName:   evidence.targetDatabaseName,
		generation:           evidence.generation,
		leaseID:              evidence.leaseID,
		controllerSHA256:     evidence.controllerSHA256,
		issuerSHA256:         evidence.issuerSHA256,
		credentialSetSHA256:  evidence.credentialSetSHA256,
		aclWriterSetSHA256:   evidence.aclWriterSetSHA256,
		renewalSequence:      evidence.renewalSequence,
	}
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt)
	if schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, receipt) != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return receipt, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestCredentialConnectionCandidate(
	ctx context.Context,
	connection *pgx.Conn,
	selector schema56PostgresExternalAdminPlaneSelector,
	expectedAdmin string,
) error {
	var clusterSystemID, databaseName, currentUser, passwordEncryption string
	var databaseOID uint32
	var superuser, createRole, recovery, readOnly bool
	if connection.QueryRow(ctx, `
SELECT pc.system_identifier::text,
       d.oid::bigint,
       pg_catalog.current_database(),
	       CURRENT_USER,
       pg_catalog.current_setting('password_encryption', false),
       r.rolsuper,
       r.rolcreaterole,
       pg_catalog.pg_is_in_recovery(),
       pg_catalog.current_setting('transaction_read_only', false)::boolean
FROM pg_catalog.pg_control_system() AS pc
JOIN pg_catalog.pg_database AS d ON d.datname = pg_catalog.current_database()
JOIN pg_catalog.pg_roles AS r ON r.rolname = CURRENT_USER
`).Scan(
		&clusterSystemID, &databaseOID, &databaseName, &currentUser, &passwordEncryption,
		&superuser, &createRole, &recovery, &readOnly,
	) != nil || clusterSystemID != selector.clusterSystemID || databaseOID != selector.targetDatabaseOID ||
		databaseName != selector.targetDatabaseName || currentUser != expectedAdmin ||
		passwordEncryption != "scram-sha-256" || !superuser || !createRole || recovery || readOnly {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentVerifyCredentialFenceCandidate(
	ctx context.Context,
	connection *pgx.Conn,
	roles []string,
) error {
	var roleCount, fencedCount, scramCount int
	if connection.QueryRow(ctx, `
SELECT count(*),
       count(*) FILTER (WHERE NOT roles.rolcanlogin),
       count(*) FILTER (WHERE auth.rolpassword LIKE 'SCRAM-SHA-256$%')
FROM pg_catalog.pg_roles AS roles
JOIN pg_catalog.pg_authid AS auth ON auth.oid = roles.oid
WHERE roles.rolname = ANY($1::text[])
`, roles).Scan(&roleCount, &fencedCount, &scramCount) != nil ||
		roleCount != len(roles) || fencedCount != len(roles) || scramCount != len(roles) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	deadline := time.Now().Add(5 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	for {
		var sessionCount int
		if connection.QueryRow(ctx, `
SELECT count(*)
FROM pg_catalog.pg_stat_activity
WHERE usename = ANY($1::text[])
  AND backend_type = 'client backend'
`, roles).Scan(&sessionCount) == nil && sessionCount == 0 {
			return nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 || ctx.Err() != nil {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		pause := 25 * time.Millisecond
		if remaining < pause {
			pause = remaining
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		case <-timer.C:
		}
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(
	credentials []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate,
) ([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate, error) {
	if len(credentials) == 0 || len(credentials) > 32 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	canonical := make([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate, len(credentials))
	for index := range credentials {
		canonical[index] = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate{
			role:     credentials[index].role,
			password: append([]byte(nil), credentials[index].password...),
		}
	}
	sort.Slice(canonical, func(left, right int) bool { return canonical[left].role < canonical[right].role })
	for index, credential := range canonical {
		if credential.role == "" || len(credential.role) > 63 ||
			!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(credential.role) ||
			len(credential.password) < 32 || len(credential.password) > 128 ||
			bytes.IndexByte(credential.password, 0) >= 0 || bytes.ContainsAny(credential.password, "\r\n") ||
			(index > 0 && canonical[index-1].role == credential.role) {
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(canonical)
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	return canonical, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(
	credentials []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate,
) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("w2cpay:schema56:host-agent-credential-set:v1\x00"))
	var count [8]byte
	binary.BigEndian.PutUint64(count[:], uint64(len(credentials)))
	_, _ = digest.Write(count[:])
	for _, credential := range credentials {
		schema56PostgresExternalAdminPlaneWriteString(digest, credential.role)
		passwordSHA256 := sha256.Sum256(credential.password)
		_, _ = digest.Write(passwordSHA256[:])
	}
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(
	credentials []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate,
) {
	for index := range credentials {
		schema56PostgresExternalAdminPlaneWipeBytes(credentials[index].password)
		credentials[index].role = ""
	}
}
