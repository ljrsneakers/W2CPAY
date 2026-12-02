package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

var errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor = errors.New(
	"schema56 PostgreSQL process-death SQL action executor refused",
)

const (
	schema56PostgresAdminPlaneProcessDeathSQLActionSourcePrefix = "BEGIN;\n"
	schema56PostgresAdminPlaneProcessDeathSQLActionSourceSuffix = "\nCOMMIT;"
)

type schema56PostgresAdminPlaneProcessDeathSQLActionSource struct {
	body       string
	sha256     [sha256.Size]byte
	byteLength int64
	upFilename string
}

// Every driver method is a single attempt. A non-nil return has unknown commit
// status; the executor always calls resolveFresh before deciding whether it is
// safe to continue. Implementations must use the already-pinned stopped C1 and
// must not open a pool, retry, register a target or change admission.
type schema56PostgresAdminPlaneProcessDeathSQLActionDriver interface {
	transitionStopped55ToDirty56(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresAdminPlaneCrashManifest,
		schema56PostgresAdminPlaneProcessDeathObservation,
		schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
		*schema56PostgresAdminPlaneCrashOwnerScope,
	) error
	applySchema56SQL(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresAdminPlaneCrashManifest,
		schema56PostgresAdminPlaneProcessDeathSQLActionSource,
		schema56PostgresAdminPlaneProcessDeathObservation,
		schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
		*schema56PostgresAdminPlaneCrashOwnerScope,
	) error
	transitionDirty56ExactToClean56(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresAdminPlaneCrashManifest,
		schema56PostgresAdminPlaneProcessDeathObservation,
		schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
		*schema56PostgresAdminPlaneCrashOwnerScope,
	) error
	resolveFresh(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresAdminPlaneCrashManifest,
		schema56PostgresAdminPlaneProcessDeathObservation,
		schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
		*schema56PostgresAdminPlaneCrashOwnerScope,
	) (schema56PostgresAdminPlaneProcessDeathObservation, error)
}

type schema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate struct {
	driver  schema56PostgresAdminPlaneProcessDeathSQLActionDriver
	source  schema56PostgresAdminPlaneProcessDeathSQLActionSource
	running atomic.Bool
}

var _ schema56PostgresAdminPlaneProcessDeathSQLActionExecutor = (*schema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate)(nil)

func newSchema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate(
	migrationsDirectory string,
	driver schema56PostgresAdminPlaneProcessDeathSQLActionDriver,
) (*schema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(driver) {
		return nil, errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	source, err := schema56PostgresAdminPlaneLoadProcessDeathSQLActionSource(migrationsDirectory)
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	return &schema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate{
		driver: driver, source: source,
	}, nil
}

func (executor *schema56PostgresAdminPlaneProcessDeathSQLActionExecutorCandidate) executeAuthorizedProcessDeathSQLAction(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	manifest schema56PostgresAdminPlaneCrashManifest,
	observation schema56PostgresAdminPlaneProcessDeathObservation,
	authorization schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	scope *schema56PostgresAdminPlaneCrashOwnerScope,
) error {
	if executor == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(executor.driver) ||
		!scope.valid(observation.currentOwner) ||
		!executor.running.CompareAndSwap(false, true) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	defer executor.running.Store(false)
	now := time.Now()
	action, actionErr := schema56PostgresAdminPlaneProcessDeathSQLActionForObservation(observation)
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathObservation(observation, manifest) != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathSQLActionExecutorAuthorization(
			authorization, now,
		) != nil ||
		actionErr != nil || action != authorization.action ||
		schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(observation) != authorization.observationSHA256 ||
		observation.key.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		observation.currentOwner.externalAuthoritySHA != authorization.externalAuthoritySHA ||
		!observation.admissionClosed ||
		executor.source.sha256 != manifest.sourceSHA256 || executor.source.body == "" {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	current := observation
	if action == schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55 {
		_ = executor.driver.transitionStopped55ToDirty56(
			ctx, selector, manifest, current, authorization, scope,
		)
		if !scope.valid(current.currentOwner) {
			return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
		}
		resolved, err := executor.driver.resolveFresh(
			ctx, selector, manifest, current, authorization, scope,
		)
		if err != nil || !schema56PostgresAdminPlaneProcessDeathSQLActionStateMatches(
			resolved, current, schema56PostgresAdminPlaneDurableDirty56,
			schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent,
		) || !scope.valid(resolved.currentOwner) {
			return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
		}
		current = resolved
	}
	if action == schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55 ||
		action == schema56PostgresAdminPlaneProcessDeathSQLActionReplayFromDirty56Absent {
		_ = executor.driver.applySchema56SQL(
			ctx, selector, manifest, executor.source, current, authorization, scope,
		)
		if !scope.valid(current.currentOwner) {
			return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
		}
		resolved, err := executor.driver.resolveFresh(
			ctx, selector, manifest, current, authorization, scope,
		)
		if err != nil || !schema56PostgresAdminPlaneProcessDeathSQLActionStateMatches(
			resolved, current, schema56PostgresAdminPlaneDurableDirty56,
			schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
		) || !scope.valid(resolved.currentOwner) {
			return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
		}
		current = resolved
	}
	_ = executor.driver.transitionDirty56ExactToClean56(
		ctx, selector, manifest, current, authorization, scope,
	)
	if !scope.valid(current.currentOwner) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	resolved, err := executor.driver.resolveFresh(
		ctx, selector, manifest, current, authorization, scope,
	)
	if err != nil || !schema56PostgresAdminPlaneProcessDeathSQLActionStateMatches(
		resolved, current, schema56PostgresAdminPlaneDurableClean56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	) || !scope.valid(resolved.currentOwner) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	return nil
}

func schema56PostgresAdminPlaneValidateProcessDeathSQLActionExecutorAuthorization(
	value schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	now time.Time,
) error {
	nowUnix := now.Unix()
	security := value.securityApproval
	operations := value.operationsApproval
	if nowUnix <= 0 || value.requestFactsSHA256 == ([sha256.Size]byte{}) ||
		value.observationSHA256 == ([sha256.Size]byte{}) ||
		(value.action != schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55 &&
			value.action != schema56PostgresAdminPlaneProcessDeathSQLActionReplayFromDirty56Absent &&
			value.action != schema56PostgresAdminPlaneProcessDeathSQLActionRepairCleanMarkerFromDirty56Exact) ||
		value.authorizationID == ([sha256.Size]byte{}) ||
		value.requesterPrincipalSHA256 == ([sha256.Size]byte{}) ||
		value.consumerPrincipalSHA256 == ([sha256.Size]byte{}) ||
		value.externalAuthoritySHA == ([sha256.Size]byte{}) ||
		value.consumedAtUnix == 0 || value.consumedAtUnix > uint64(nowUnix) ||
		value.expiresAtUnix <= uint64(nowUnix) || !value.admissionClosed ||
		security.duty != schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity ||
		operations.duty != schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutyOperations ||
		security.requestFactsSHA256 != value.requestFactsSHA256 ||
		operations.requestFactsSHA256 != value.requestFactsSHA256 ||
		security.approverPrincipalSHA256 == ([sha256.Size]byte{}) ||
		operations.approverPrincipalSHA256 == ([sha256.Size]byte{}) ||
		security.approvalEvidenceSHA256 == ([sha256.Size]byte{}) ||
		operations.approvalEvidenceSHA256 == ([sha256.Size]byte{}) ||
		security.approvalEvidenceSHA256 == operations.approvalEvidenceSHA256 ||
		security.approvedAtUnix == 0 || security.approvedAtUnix > value.consumedAtUnix ||
		operations.approvedAtUnix == 0 || operations.approvedAtUnix > value.consumedAtUnix ||
		security.expiresAtUnix <= uint64(nowUnix) ||
		security.expiresAtUnix > value.expiresAtUnix ||
		operations.expiresAtUnix <= uint64(nowUnix) ||
		operations.expiresAtUnix > value.expiresAtUnix ||
		security.factsSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionApprovalSHA256(security) ||
		operations.factsSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionApprovalSHA256(operations) ||
		!schema56PostgresAdminPlaneProcessDeathSQLActionPrincipalsDistinct(value) ||
		value.operatorSetSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionOperatorSetSHA256(value) ||
		value.factsSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidenceSHA256(value) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	return nil
}

func schema56PostgresAdminPlaneProcessDeathSQLActionStateMatches(
	resolved schema56PostgresAdminPlaneProcessDeathObservation,
	prior schema56PostgresAdminPlaneProcessDeathObservation,
	phase schema56PostgresAdminPlaneDurablePhase,
	target schema56PostgresAdminPlaneProcessDeathTargetSQLState,
) bool {
	if resolved.key != prior.key || resolved.phase != phase || resolved.targetSQLState != target ||
		resolved.currentOwner != prior.currentOwner || !resolved.admissionClosed ||
		schema56PostgresAdminPlaneValidateProcessDeathTargetSQLEvidence(resolved) != nil {
		return false
	}
	wantHold, err := schema56PostgresAdminPlaneProcessDeathHoldForMarker(
		phase, resolved.markerVersion, resolved.markerDirty,
	)
	if err != nil || resolved.hold != wantHold {
		return false
	}
	wantRecovery, err := schema56PostgresAdminPlaneProcessDeathSQLRecoveryHoldForState(phase, target)
	return err == nil && resolved.recoveryHold == wantRecovery
}

func schema56PostgresAdminPlaneLoadProcessDeathSQLActionSource(
	directory string,
) (schema56PostgresAdminPlaneProcessDeathSQLActionSource, error) {
	binding, exists := compiledCandidateMigrationSource(56)
	if !exists || strings.TrimSpace(directory) == "" {
		return schema56PostgresAdminPlaneProcessDeathSQLActionSource{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	path := filepath.Join(directory, binding.UpFilename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 ||
		info.Size() > candidateMigrationSourceMaximumBytes {
		return schema56PostgresAdminPlaneProcessDeathSQLActionSource{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	file, err := os.Open(path)
	if err != nil {
		return schema56PostgresAdminPlaneProcessDeathSQLActionSource{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	hash := sha256.New()
	bytes, readErr := io.ReadAll(io.TeeReader(
		io.LimitReader(file, candidateMigrationSourceMaximumBytes+1), hash,
	))
	closeErr := file.Close()
	want, decodeErr := hex.DecodeString(binding.UpSHA256)
	if readErr != nil || closeErr != nil || decodeErr != nil || int64(len(bytes)) != info.Size() ||
		int64(len(bytes)) > candidateMigrationSourceMaximumBytes || len(want) != sha256.Size ||
		subtle.ConstantTimeCompare(hash.Sum(nil), want) != 1 ||
		!strings.HasPrefix(string(bytes), schema56PostgresAdminPlaneProcessDeathSQLActionSourcePrefix) ||
		!strings.HasSuffix(string(bytes), schema56PostgresAdminPlaneProcessDeathSQLActionSourceSuffix) ||
		strings.Count(string(bytes), "BEGIN;") != 1 || strings.Count(string(bytes), "COMMIT;") != 1 {
		return schema56PostgresAdminPlaneProcessDeathSQLActionSource{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	body := strings.TrimSuffix(
		strings.TrimPrefix(string(bytes), schema56PostgresAdminPlaneProcessDeathSQLActionSourcePrefix),
		schema56PostgresAdminPlaneProcessDeathSQLActionSourceSuffix,
	)
	if strings.TrimSpace(body) == "" {
		return schema56PostgresAdminPlaneProcessDeathSQLActionSource{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionExecutor
	}
	var digest [sha256.Size]byte
	copy(digest[:], want)
	return schema56PostgresAdminPlaneProcessDeathSQLActionSource{
		body: body, sha256: digest, byteLength: int64(len(bytes)), upFilename: binding.UpFilename,
	}, nil
}
