package migration

import (
	"crypto/sha256"
	"errors"
)

var errSchema56PostgresAdminPlaneProcessDeathSQLRecovery = errors.New(
	"schema56 PostgreSQL admin-plane process-death SQL recovery remains held",
)

// This is read-only classification evidence. Every disposition remains a HOLD:
// none grants SQL execution, marker repair, role-login enablement, HBA, writers,
// or admission.
type schema56PostgresAdminPlaneProcessDeathTargetSQLState uint8

const (
	schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent schema56PostgresAdminPlaneProcessDeathTargetSQLState = iota + 1
	schema56PostgresAdminPlaneProcessDeathTargetSQLExact
	schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent
)

type schema56PostgresAdminPlaneProcessDeathSQLRecoveryHold uint8

const (
	schema56PostgresAdminPlaneProcessDeathHoldRetrySchema56FromStopped55RequiresNewAuthorization schema56PostgresAdminPlaneProcessDeathSQLRecoveryHold = iota + 1
	schema56PostgresAdminPlaneProcessDeathHoldReplaySchema56SQLRequiresNewAuthorization
	schema56PostgresAdminPlaneProcessDeathHoldRepairClean56MarkerRequiresNewAuthorization
	schema56PostgresAdminPlaneProcessDeathHoldClean56PendingSchema57
	schema56PostgresAdminPlaneProcessDeathHoldInconsistent
)

func schema56PostgresAdminPlaneProcessDeathSQLRecoveryHoldForState(
	phase schema56PostgresAdminPlaneDurablePhase,
	target schema56PostgresAdminPlaneProcessDeathTargetSQLState,
) (schema56PostgresAdminPlaneProcessDeathSQLRecoveryHold, error) {
	switch phase {
	case schema56PostgresAdminPlaneDurableStopped55:
		if target == schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent {
			return schema56PostgresAdminPlaneProcessDeathHoldRetrySchema56FromStopped55RequiresNewAuthorization, nil
		}
	case schema56PostgresAdminPlaneDurableDirty56:
		switch target {
		case schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent:
			return schema56PostgresAdminPlaneProcessDeathHoldReplaySchema56SQLRequiresNewAuthorization, nil
		case schema56PostgresAdminPlaneProcessDeathTargetSQLExact:
			return schema56PostgresAdminPlaneProcessDeathHoldRepairClean56MarkerRequiresNewAuthorization, nil
		}
	case schema56PostgresAdminPlaneDurableClean56:
		if target == schema56PostgresAdminPlaneProcessDeathTargetSQLExact {
			return schema56PostgresAdminPlaneProcessDeathHoldClean56PendingSchema57, nil
		}
	}
	if target == schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent ||
		target == schema56PostgresAdminPlaneProcessDeathTargetSQLExact ||
		target == schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent {
		return schema56PostgresAdminPlaneProcessDeathHoldInconsistent, nil
	}
	return 0, errSchema56PostgresAdminPlaneProcessDeathSQLRecovery
}

func schema56PostgresAdminPlaneValidateProcessDeathTargetSQLEvidence(
	value schema56PostgresAdminPlaneProcessDeathObservation,
) error {
	zero := [sha256.Size]byte{}
	switch value.targetSQLState {
	case schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent,
		schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent:
		if value.targetCatalogSHA256 != zero ||
			value.targetAuthorizationSHA256 != zero ||
			value.targetBusinessSHA256 != zero {
			return errSchema56PostgresAdminPlaneProcessDeathSQLRecovery
		}
	case schema56PostgresAdminPlaneProcessDeathTargetSQLExact:
		catalog, catalogOK := schema56PostgresAdminPlaneDecodeSHA256(
			schema56PostgresAdminPlaneTargetCatalogExpectedSHA256,
		)
		authorization, authorizationOK := schema56PostgresAdminPlaneDecodeSHA256(
			schema56PostgresAdminPlaneTargetAuthorizationExpectedSHA256,
		)
		if !catalogOK || !authorizationOK ||
			value.targetCatalogSHA256 != catalog ||
			value.targetAuthorizationSHA256 != authorization ||
			value.targetBusinessSHA256 == zero ||
			value.targetBusinessSHA256 != value.latestRecord.businessSHA256 {
			return errSchema56PostgresAdminPlaneProcessDeathSQLRecovery
		}
	default:
		return errSchema56PostgresAdminPlaneProcessDeathSQLRecovery
	}
	return nil
}

func schema56PostgresAdminPlaneProcessDeathSQLRecoveryObservationSHA256(
	value schema56PostgresAdminPlaneProcessDeathObservation,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(
		hash, "w2cpay/schema56/admin-plane/process-death-sql-recovery-observation/v1",
	)
	_, _ = hash.Write(value.key.selectorSHA256[:])
	_, _ = hash.Write(value.key.stoppedReceiptSHA256[:])
	_, _ = hash.Write(value.key.manifestSHA256[:])
	_, _ = hash.Write([]byte{byte(value.hold), byte(value.phase)})
	schema56PostgresAdminPlaneCrashWriteUint64(hash, uint64(value.markerVersion))
	if value.markerDirty {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	_, _ = hash.Write(value.latestRecord.factsSHA256[:])
	_, _ = hash.Write(value.currentOwner.factsSHA256[:])
	_, _ = hash.Write([]byte{
		value.chainLength, byte(value.targetSQLState), byte(value.recoveryHold),
	})
	if value.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	_, _ = hash.Write(value.targetCatalogSHA256[:])
	_, _ = hash.Write(value.targetAuthorizationSHA256[:])
	_, _ = hash.Write(value.targetBusinessSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}
