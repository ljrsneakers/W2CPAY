package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

const targetForwardPreflightTimeout = 30 * time.Second

// RepairCandidateSchemaVersion is the one exact isolated repair candidate.
// It is not a range or a production release ceiling. Every other candidate
// must have an exact protected descriptor and non-nil compiled factory.
const RepairCandidateSchemaVersion uint = 55

var ErrTargetForwardPreflightRequired = errors.New(
	"candidate target requires a compiled target-specific stopped-safe preflight",
)

var ErrTargetForwardPreflightContextRequired = errors.New(
	"protected candidate target requires the context-aware migration API",
)

var ErrTargetForwardPreflightBase = errors.New(
	"candidate target requires its exact clean base schema",
)

var ErrTargetForwardPreflightReceipt = errors.New(
	"candidate stopped-safe preflight returned invalid evidence",
)

var ErrTargetForwardStopChanged = errors.New(
	"candidate stopped-safe state changed before migration marker update",
)

var ErrTargetForwardCommittedMarkerRequired = errors.New(
	"candidate target requires committed marker resolution",
)

var ErrTargetForwardCommittedMarkerUnresolved = errors.New(
	"candidate committed marker state is unresolved",
)

type forwardPreflightInput struct {
	Current    uint
	Target     uint
	Authorized uint
	Candidate  bool
}

// forwardStopReceipt binds the committed stopped-safe state created by a
// target-specific preflight. The receipt is only a comparison token: database
// role, ACL, backend, catalog and business state remain authoritative and must
// be re-read by VerifyCommittedStop before SetVersion.
type forwardStopReceipt struct {
	Current         uint
	Target          uint
	StopStateSHA256 [sha256.Size]byte
	CatalogSHA256   [sha256.Size]byte
	BusinessSHA256  [sha256.Size]byte
}

type forwardPreflightPhase uint8

const (
	forwardPreflightBeforeDirtyMarker forwardPreflightPhase = iota + 1
	forwardPreflightBeforeCleanMarker
)

type forwardCommittedMarkerPhase uint8

const (
	forwardCommittedMarkerDirty forwardCommittedMarkerPhase = iota + 1
	forwardCommittedMarkerClean
)

// targetForwardPreflight is internal and selected only by the compiled target
// registry. CLI arguments, environment variables and migration files cannot
// choose an arbitrary hook or SQL body.
type targetForwardPreflight interface {
	Open(string) (targetForwardPreflight, error)
	Close() error
	Prepare(
		context.Context,
		forwardPreflightInput,
	) (forwardStopReceipt, error)
	VerifyCommittedStop(
		context.Context,
		forwardStopReceipt,
		forwardPreflightPhase,
	) error
}

// targetForwardCommittedMarkerResolver runs only after the underlying driver
// has committed the corresponding schema_migrations marker. An error is
// fail-stopped: it can never undo or reinterpret that marker commit. The
// implementation must resolve its durable phase through fresh database truth
// before returning success.
type targetForwardCommittedMarkerResolver interface {
	ResolveCommittedMarker(
		context.Context,
		forwardStopReceipt,
		forwardCommittedMarkerPhase,
	) error
}

type targetForwardPreflightFactory func(
	*sql.DB,
) (targetForwardPreflight, error)

type candidateTargetMode uint8

const (
	candidateTargetRepair candidateTargetMode = iota + 1
	candidateTargetStoppedSafe
)

type candidateTargetDescriptor struct {
	Target       uint
	RequiredBase uint
	Mode         candidateTargetMode
	Factory      targetForwardPreflightFactory
	UpFilename   string
	UpSHA256     string
}

// IsCompiledCandidateTarget is a read-only CLI admission check. Repair V55 is
// explicitly supported without a stopped-safe hook. Future protected targets
// must be added here only in the same reviewed change that registers their
// concrete PostgreSQL preflight in compiledTargetForwardPreflights.
func IsCompiledCandidateTarget(target uint) bool {
	_, exists := candidateTargetDescriptorFor(
		target,
		compiledCandidateTargetDescriptors(),
	)
	return exists
}

func candidateTargetDescriptorFor(
	target uint,
	descriptors map[uint]candidateTargetDescriptor,
) (candidateTargetDescriptor, bool) {
	descriptor, exists := descriptors[target]
	if !exists || validateCandidateTargetDescriptor(target, descriptor) != nil {
		return candidateTargetDescriptor{}, false
	}
	return descriptor, true
}

func validateCandidateTargetDescriptor(
	key uint,
	descriptor candidateTargetDescriptor,
) error {
	if key == 0 || descriptor.Target != key ||
		descriptor.RequiredBase == ^uint(0) ||
		descriptor.RequiredBase+1 != descriptor.Target ||
		descriptor.Target <= ReleaseSchemaMax {
		return ErrCandidateMigrationAuthorization
	}
	switch descriptor.Mode {
	case candidateTargetRepair:
		if descriptor.Target != RepairCandidateSchemaVersion ||
			descriptor.RequiredBase != ReleaseSchemaMax ||
			descriptor.Factory != nil {
			return ErrCandidateMigrationAuthorization
		}
	case candidateTargetStoppedSafe:
		if descriptor.Target <= RepairCandidateSchemaVersion ||
			descriptor.Factory == nil {
			return ErrTargetForwardPreflightRequired
		}
	default:
		return ErrCandidateMigrationAuthorization
	}
	if err := validateCandidateMigrationSourceBinding(descriptor); err != nil {
		return err
	}
	return nil
}

func openTargetForwardPreflights(
	databaseURL string,
	source map[uint]targetForwardPreflight,
) (map[uint]targetForwardPreflight, error) {
	if len(source) == 0 {
		return nil, nil
	}
	opened := make(map[uint]targetForwardPreflight, len(source))
	targets := sortedTargetForwardPreflightKeys(source)
	for _, target := range targets {
		preflight := source[target]
		if target == 0 || preflight == nil {
			return nil, errors.Join(
				ErrTargetForwardPreflightRequired,
				closeTargetForwardPreflights(opened),
			)
		}
		rebound, err := preflight.Open(databaseURL)
		if err != nil || rebound == nil {
			var reboundCloseErr error
			if rebound != nil {
				reboundCloseErr = rebound.Close()
			}
			return nil, errors.Join(
				fmt.Errorf("open target v%d stopped-safe preflight", target),
				err,
				reboundCloseErr,
				closeTargetForwardPreflights(opened),
			)
		}
		opened[target] = rebound
	}
	return opened, nil
}

func closeTargetForwardPreflights(
	preflights map[uint]targetForwardPreflight,
) error {
	var result error
	targets := sortedTargetForwardPreflightKeys(preflights)
	for index := len(targets) - 1; index >= 0; index-- {
		preflight := preflights[targets[index]]
		if preflight != nil {
			result = errors.Join(result, preflight.Close())
		}
	}
	return result
}

func sortedTargetForwardPreflightKeys(
	preflights map[uint]targetForwardPreflight,
) []uint {
	targets := make([]uint, 0, len(preflights))
	for target := range preflights {
		targets = append(targets, target)
	}
	sort.Slice(targets, func(left, right int) bool {
		return targets[left] < targets[right]
	})
	return targets
}

type activeForwardGuard struct {
	ctx                context.Context
	policy             forwardPolicy
	operationIdentity  *postgresControlSessionIdentity
	preflight          targetForwardPreflight
	markerResolver     targetForwardCommittedMarkerResolver
	receipt            *forwardStopReceipt
	dirtyMarkerWritten bool
	cleanMarkerWritten bool
}

func (driver *forwardGuardDriver) bindProtectedMigrationControlSessionsUnderLock(
	active *activeForwardGuard,
) error {
	if active == nil || !active.policy.candidate ||
		active.policy.descriptor.Mode != candidateTargetStoppedSafe {
		return nil
	}
	if active.operationIdentity == nil {
		return ErrPostgresControlSessionIdentity
	}
	protectedCtx, err := protectedMigrationControlSessionContext(
		active.ctx,
		*active.operationIdentity,
		driver.Driver,
	)
	if err != nil {
		return err
	}
	driver.policyMu.Lock()
	defer driver.policyMu.Unlock()
	if driver.active != active {
		return errors.New(
			"forward migration guard changed during control-session binding",
		)
	}
	active.ctx = protectedCtx
	return nil
}

func compiledCandidateTargetDescriptors() map[uint]candidateTargetDescriptor {
	repairSource, exists := compiledCandidateMigrationSource(
		RepairCandidateSchemaVersion,
	)
	if !exists {
		return nil
	}
	descriptors := map[uint]candidateTargetDescriptor{
		RepairCandidateSchemaVersion: {
			Target:       RepairCandidateSchemaVersion,
			RequiredBase: ReleaseSchemaMax,
			Mode:         candidateTargetRepair,
			UpFilename:   repairSource.UpFilename,
			UpSHA256:     repairSource.UpSHA256,
		},
	}
	// Schema56 is deliberately absent. The protocol is executable and tested,
	// but no later target exists until a reviewed stopped-safe descriptor and
	// PostgreSQL factory are compiled here together. Never populate this
	// registry from configuration or migration-file contents.
	return descriptors
}

func compiledTargetForwardPreflights(
	db *sql.DB,
) (map[uint]targetForwardPreflight, error) {
	return buildTargetForwardPreflights(
		db,
		compiledCandidateTargetDescriptors(),
	)
}

func buildTargetForwardPreflights(
	db *sql.DB,
	descriptors map[uint]candidateTargetDescriptor,
) (map[uint]targetForwardPreflight, error) {
	if len(descriptors) == 0 {
		return nil, nil
	}
	targets := make([]uint, 0, len(descriptors))
	for target := range descriptors {
		targets = append(targets, target)
	}
	sort.Slice(targets, func(left, right int) bool {
		return targets[left] < targets[right]
	})
	built := make(map[uint]targetForwardPreflight, len(descriptors))
	for _, target := range targets {
		descriptor := descriptors[target]
		if err := validateCandidateTargetDescriptor(target, descriptor); err != nil {
			return nil, errors.Join(
				fmt.Errorf(
					"invalid compiled candidate target v%d: %w",
					target,
					err,
				),
				closeTargetForwardPreflights(built),
			)
		}
		if descriptor.Mode == candidateTargetRepair {
			continue
		}
		if db == nil {
			return nil, errors.Join(
				errors.New("compiled protected target requires a database"),
				closeTargetForwardPreflights(built),
			)
		}
		preflight, err := descriptor.Factory(db)
		if err != nil || preflight == nil {
			var preflightCloseErr error
			if preflight != nil {
				preflightCloseErr = preflight.Close()
			}
			return nil, errors.Join(
				fmt.Errorf("build target v%d stopped-safe preflight", target),
				err,
				preflightCloseErr,
				closeTargetForwardPreflights(built),
			)
		}
		built[target] = preflight
	}
	return built, nil
}

func cloneTargetForwardPreflights(
	source map[uint]targetForwardPreflight,
) map[uint]targetForwardPreflight {
	if len(source) == 0 {
		return nil
	}
	cloned := make(map[uint]targetForwardPreflight, len(source))
	for target, preflight := range source {
		if target != 0 && preflight != nil {
			cloned[target] = preflight
		}
	}
	return cloned
}

func (driver *forwardGuardDriver) hasTargetPreflight(target uint) bool {
	if driver == nil {
		return false
	}
	driver.policyMu.Lock()
	defer driver.policyMu.Unlock()
	preflight, exists := driver.preflights[target]
	return exists && preflight != nil
}

func (driver *forwardGuardDriver) prepareTargetForwardPreflightUnderLock(
	current int,
	active *activeForwardGuard,
) error {
	if active == nil || !active.policy.candidate ||
		active.policy.descriptor.Mode != candidateTargetStoppedSafe {
		return nil
	}
	if current >= 0 && uint(current) == active.policy.target {
		// A clean already-at-target call is an idempotent no-op. golang-migrate
		// will not call SetVersion, so no new stopped-safe transition is needed.
		return nil
	}
	driver.policyMu.Lock()
	preflight, exists := driver.preflights[active.policy.target]
	driver.policyMu.Unlock()
	if !exists || preflight == nil {
		return fmt.Errorf(
			"%w: target v%d",
			ErrTargetForwardPreflightRequired,
			active.policy.target,
		)
	}
	if current < 0 ||
		uint(current) != active.policy.descriptor.RequiredBase ||
		active.policy.target != active.policy.descriptor.RequiredBase+1 {
		return fmt.Errorf(
			"%w: current v%d target v%d required base v%d",
			ErrTargetForwardPreflightBase,
			current,
			active.policy.target,
			active.policy.descriptor.RequiredBase,
		)
	}
	markerResolver, ok := preflight.(targetForwardCommittedMarkerResolver)
	if !ok || markerResolver == nil {
		return fmt.Errorf(
			"%w: target v%d",
			ErrTargetForwardCommittedMarkerRequired,
			active.policy.target,
		)
	}

	ctx, cancel := targetPreflightContext(active.ctx)
	if err := ctx.Err(); err != nil {
		cancel()
		return err
	}
	if _, err := requireProtectedMigrationControlSessions(ctx); err != nil {
		cancel()
		return err
	}
	phaseCtx, revokePhase, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(ctx)
	if err != nil {
		cancel()
		return err
	}
	defer func() {
		cancel()
		revokePhase()
	}()
	receipt, err := preflight.Prepare(phaseCtx, forwardPreflightInput{
		Current:    uint(current),
		Target:     active.policy.target,
		Authorized: active.policy.authorized,
		Candidate:  active.policy.candidate,
	})
	if err != nil {
		return fmt.Errorf(
			"prepare stopped-safe target v%d preflight: %w",
			active.policy.target,
			err,
		)
	}
	if err := phaseCtx.Err(); err != nil {
		return err
	}
	if err := validateForwardStopReceipt(
		receipt,
		uint(current),
		active.policy.target,
	); err != nil {
		return err
	}

	driver.policyMu.Lock()
	defer driver.policyMu.Unlock()
	if driver.active != active {
		return errors.New("forward migration guard changed during preflight")
	}
	active.preflight = preflight
	active.markerResolver = markerResolver
	active.receipt = &receipt
	return nil
}

func (driver *forwardGuardDriver) resolveTargetForwardCommittedMarker(
	version int,
	dirty bool,
	active *activeForwardGuard,
) error {
	if active == nil || !active.policy.candidate ||
		active.policy.descriptor.Mode != candidateTargetStoppedSafe {
		return nil
	}
	if version < 0 || uint(version) != active.policy.target ||
		active.markerResolver == nil || active.receipt == nil {
		return fmt.Errorf(
			"%w: target v%d marker v%d",
			ErrTargetForwardCommittedMarkerRequired,
			active.policy.target,
			version,
		)
	}
	phase := forwardCommittedMarkerDirty
	if dirty {
		if active.dirtyMarkerWritten || active.cleanMarkerWritten {
			return fmt.Errorf(
				"%w: duplicate dirty marker for v%d",
				ErrTargetForwardCommittedMarkerUnresolved,
				version,
			)
		}
	} else {
		phase = forwardCommittedMarkerClean
		if !active.dirtyMarkerWritten || active.cleanMarkerWritten {
			return fmt.Errorf(
				"%w: clean marker without resolved dirty marker for v%d",
				ErrTargetForwardCommittedMarkerUnresolved,
				version,
			)
		}
	}
	ctx, cancel := targetPreflightContext(active.ctx)
	if err := ctx.Err(); err != nil {
		cancel()
		return err
	}
	if _, err := requireProtectedMigrationControlSessions(ctx); err != nil {
		cancel()
		return err
	}
	phaseCtx, revokePhase, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(ctx)
	if err != nil {
		cancel()
		return err
	}
	defer func() {
		cancel()
		revokePhase()
	}()
	if err := active.markerResolver.ResolveCommittedMarker(
		phaseCtx,
		*active.receipt,
		phase,
	); err != nil {
		return fmt.Errorf(
			"%w: target v%d phase %d: %w",
			ErrTargetForwardCommittedMarkerUnresolved,
			active.policy.target,
			phase,
			err,
		)
	}
	if err := phaseCtx.Err(); err != nil {
		return err
	}
	return nil
}

func (driver *forwardGuardDriver) verifyTargetForwardStopBeforeSetVersion(
	version int,
	dirty bool,
	active *activeForwardGuard,
) error {
	if active == nil || !active.policy.candidate ||
		active.policy.descriptor.Mode != candidateTargetStoppedSafe {
		return nil
	}
	if version < 0 || uint(version) != active.policy.target ||
		active.preflight == nil || active.receipt == nil {
		return fmt.Errorf(
			"%w: target v%d marker v%d",
			ErrTargetForwardPreflightReceipt,
			active.policy.target,
			version,
		)
	}

	phase := forwardPreflightBeforeDirtyMarker
	if dirty {
		if active.dirtyMarkerWritten || active.cleanMarkerWritten {
			return fmt.Errorf(
				"%w: duplicate dirty marker for v%d",
				ErrTargetForwardPreflightReceipt,
				version,
			)
		}
	} else {
		phase = forwardPreflightBeforeCleanMarker
		if !active.dirtyMarkerWritten || active.cleanMarkerWritten {
			return fmt.Errorf(
				"%w: clean marker without one prepared dirty marker for v%d",
				ErrTargetForwardPreflightReceipt,
				version,
			)
		}
	}

	ctx, cancel := targetPreflightContext(active.ctx)
	if err := ctx.Err(); err != nil {
		cancel()
		return err
	}
	if _, err := requireProtectedMigrationControlSessions(ctx); err != nil {
		cancel()
		return err
	}
	phaseCtx, revokePhase, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(ctx)
	if err != nil {
		cancel()
		return err
	}
	defer func() {
		cancel()
		revokePhase()
	}()
	if err := active.preflight.VerifyCommittedStop(
		phaseCtx,
		*active.receipt,
		phase,
	); err != nil {
		return fmt.Errorf(
			"%w: target v%d phase %d: %w",
			ErrTargetForwardStopChanged,
			active.policy.target,
			phase,
			err,
		)
	}
	if err := phaseCtx.Err(); err != nil {
		return err
	}
	return nil
}

func targetPreflightContext(
	parent context.Context,
) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, targetForwardPreflightTimeout)
}

func validateForwardStopReceipt(
	receipt forwardStopReceipt,
	current uint,
	target uint,
) error {
	if receipt.Current != current || receipt.Target != target ||
		isZeroSHA256(receipt.StopStateSHA256) ||
		isZeroSHA256(receipt.CatalogSHA256) ||
		isZeroSHA256(receipt.BusinessSHA256) {
		return fmt.Errorf(
			"%w: receipt current v%d target v%d",
			ErrTargetForwardPreflightReceipt,
			receipt.Current,
			receipt.Target,
		)
	}
	return nil
}

func isZeroSHA256(value [sha256.Size]byte) bool {
	return value == [sha256.Size]byte{}
}
