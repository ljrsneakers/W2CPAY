package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate struct {
	clusterSystemID    string
	targetDatabaseOID  uint32
	targetDatabaseName string
	hbaFile            string
	rulesSHA256        [sha256.Size]byte
}

// This primitive is intentionally post-replace only. A false/ambiguous reload,
// identity drift, parser error or failure to reach the exact independently
// pinned observation returns no proof and must leave admission fail stopped.
func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReloadHBAAndObservePostgresCandidate(
	ctx context.Context,
	connection *pgx.Conn,
	selector schema56PostgresExternalAdminPlaneSelector,
	replacedPolicySHA256 [sha256.Size]byte,
	expectedHBAFile string,
) error {
	if ctx == nil || ctx.Err() != nil || connection == nil || connection.IsClosed() ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		replacedPolicySHA256 != selector.hbaPolicySHA256 || expectedHBAFile == "" ||
		!filepath.IsAbs(expectedHBAFile) || filepath.Clean(expectedHBAFile) != expectedHBAFile {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	before, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
	if err != nil || !schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAIdentityMatchesCandidate(
		before, selector, expectedHBAFile,
	) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var reloaded bool
	if connection.QueryRow(ctx, `SELECT pg_catalog.pg_reload_conf()`).Scan(&reloaded) != nil || !reloaded {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	deadline := time.Now().Add(5 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	for {
		observation, observeErr := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
		if observeErr == nil && schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAIdentityMatchesCandidate(
			observation, selector, expectedHBAFile,
		) && schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAReloadSHA256Candidate(
			observation, replacedPolicySHA256, selector.hbaPolicyVersion,
		) == selector.hbaReloadSHA256 {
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

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(
	ctx context.Context,
	connection *pgx.Conn,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate, error) {
	var observation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate
	if ctx == nil || ctx.Err() != nil || connection == nil || connection.IsClosed() {
		return observation, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if connection.QueryRow(ctx, `
SELECT pc.system_identifier::text,
       d.oid::bigint,
       pg_catalog.current_database(),
       pg_catalog.current_setting('hba_file', false)
FROM pg_catalog.pg_control_system() AS pc
JOIN pg_catalog.pg_database AS d
  ON d.datname = pg_catalog.current_database()
`).Scan(
		&observation.clusterSystemID,
		&observation.targetDatabaseOID,
		&observation.targetDatabaseName,
		&observation.hbaFile,
	) != nil || !validPostgresSystemIdentifier(observation.clusterSystemID) ||
		observation.targetDatabaseOID == 0 || observation.targetDatabaseName == "" ||
		!filepath.IsAbs(observation.hbaFile) || filepath.Clean(observation.hbaFile) != observation.hbaFile {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	rows, err := connection.Query(ctx, `
SELECT line_number::bigint,
       type,
       database::text,
       user_name::text,
       address,
       netmask,
       auth_method,
       options::text,
       error
FROM pg_catalog.pg_hba_file_rules
ORDER BY line_number
`)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer rows.Close()
	digest := sha256.New()
	_, _ = digest.Write([]byte("w2cpay:schema56:host-agent-hba-rules:v1\x00"))
	var count uint64
	for rows.Next() {
		var line uint64
		var ruleType, databases, users, address, netmask, method, options, parseError *string
		if rows.Scan(&line, &ruleType, &databases, &users, &address, &netmask, &method, &options, &parseError) != nil ||
			parseError != nil || ruleType == nil || databases == nil || users == nil || method == nil {
			return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		count++
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAWriteUint64Candidate(digest, line)
		for _, value := range []*string{ruleType, databases, users, address, netmask, method, options} {
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAWriteNullableCandidate(digest, value)
		}
	}
	if rows.Err() != nil || count == 0 {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAWriteUint64Candidate(digest, count)
	copy(observation.rulesSHA256[:], digest.Sum(nil))
	return observation, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAReloadSHA256Candidate(
	observation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate,
	policySHA256 [sha256.Size]byte,
	policyVersion uint64,
) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("w2cpay:schema56:host-agent-hba-reload:v1\x00"))
	schema56PostgresExternalAdminPlaneWriteString(digest, observation.clusterSystemID)
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAWriteUint64Candidate(digest, uint64(observation.targetDatabaseOID))
	schema56PostgresExternalAdminPlaneWriteString(digest, observation.targetDatabaseName)
	schema56PostgresExternalAdminPlaneWriteString(digest, observation.hbaFile)
	_, _ = digest.Write(policySHA256[:])
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAWriteUint64Candidate(digest, policyVersion)
	_, _ = digest.Write(observation.rulesSHA256[:])
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAIdentityMatchesCandidate(
	observation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	expectedHBAFile string,
) bool {
	return observation.clusterSystemID == selector.clusterSystemID &&
		observation.targetDatabaseOID == selector.targetDatabaseOID &&
		observation.targetDatabaseName == selector.targetDatabaseName &&
		observation.hbaFile == expectedHBAFile && observation.rulesSHA256 != ([sha256.Size]byte{})
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAWriteNullableCandidate(
	digest hash.Hash,
	value *string,
) {
	if value == nil {
		_, _ = digest.Write([]byte{0})
		return
	}
	_, _ = digest.Write([]byte{1})
	schema56PostgresExternalAdminPlaneWriteString(digest, *value)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAWriteUint64Candidate(
	digest hash.Hash,
	value uint64,
) {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], value)
	_, _ = digest.Write(raw[:])
}
