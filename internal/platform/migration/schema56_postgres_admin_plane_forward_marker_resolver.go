package migration

import (
	"context"
	"errors"
	"sync"
)

var errSchema56PostgresAdminPlaneForwardMarkerResolver = errors.New(
	"schema56 PostgreSQL admin-plane forward marker resolver refused",
)

type schema56PostgresAdminPlaneCommittedMarkerCoordinator interface {
	persistDirty56(
		context.Context,
		schema56PostgresAdminPlaneCrashRecord,
	) (schema56PostgresAdminPlaneCrashRecord, error)
	persistClean56(
		context.Context,
		schema56PostgresAdminPlaneCrashRecord,
	) (schema56PostgresAdminPlaneCrashRecord, error)
}

type schema56PostgresAdminPlaneForwardMarkerResolver struct {
	mu          sync.Mutex
	coordinator schema56PostgresAdminPlaneCommittedMarkerCoordinator
	manifest    schema56PostgresAdminPlaneCrashManifest
	stopped55   schema56PostgresAdminPlaneCrashRecord
	record      schema56PostgresAdminPlaneCrashRecord
}

var _ targetForwardCommittedMarkerResolver = (*schema56PostgresAdminPlaneForwardMarkerResolver)(nil)
var _ schema56PostgresAdminPlaneCommittedMarkerCoordinator = (*schema56PostgresAdminPlanePostMarkerCoordinator)(nil)

func newSchema56PostgresAdminPlaneForwardMarkerResolver(
	coordinator schema56PostgresAdminPlaneCommittedMarkerCoordinator,
	manifest schema56PostgresAdminPlaneCrashManifest,
	stopped55 schema56PostgresAdminPlaneCrashRecord,
) (*schema56PostgresAdminPlaneForwardMarkerResolver, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(coordinator) ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(stopped55, manifest) != nil ||
		stopped55.phase != schema56PostgresAdminPlaneDurableStopped55 {
		return nil, errSchema56PostgresAdminPlaneForwardMarkerResolver
	}
	return &schema56PostgresAdminPlaneForwardMarkerResolver{
		coordinator: coordinator,
		manifest:    manifest,
		stopped55:   stopped55,
		record:      stopped55,
	}, nil
}

func (resolver *schema56PostgresAdminPlaneForwardMarkerResolver) ResolveCommittedMarker(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardCommittedMarkerPhase,
) error {
	if resolver == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresAdminPlaneForwardMarkerResolver
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	if schema56PostgresExternalAdminPlaneNilInterface(resolver.coordinator) ||
		schema56PostgresAdminPlaneValidateCrashManifest(resolver.manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(resolver.stopped55, resolver.manifest) != nil ||
		resolver.stopped55.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		schema56PostgresAdminPlaneValidateCrashRecord(resolver.record, resolver.manifest) != nil ||
		receipt.Current != 55 || receipt.Target != 56 ||
		receipt.StopStateSHA256 != resolver.stopped55.stopStateSHA256 ||
		receipt.CatalogSHA256 != resolver.stopped55.catalogSHA256 ||
		receipt.BusinessSHA256 != resolver.stopped55.businessSHA256 {
		return errSchema56PostgresAdminPlaneForwardMarkerResolver
	}
	prior := resolver.record
	var (
		next schema56PostgresAdminPlaneCrashRecord
		err  error
	)
	switch phase {
	case forwardCommittedMarkerDirty:
		if prior.phase != schema56PostgresAdminPlaneDurableStopped55 {
			return errSchema56PostgresAdminPlaneForwardMarkerResolver
		}
		next, err = resolver.coordinator.persistDirty56(ctx, prior)
	case forwardCommittedMarkerClean:
		if prior.phase != schema56PostgresAdminPlaneDurableDirty56 {
			return errSchema56PostgresAdminPlaneForwardMarkerResolver
		}
		next, err = resolver.coordinator.persistClean56(ctx, prior)
	default:
		return errSchema56PostgresAdminPlaneForwardMarkerResolver
	}
	if err != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(next, resolver.manifest) != nil ||
		next.key != prior.key || next.priorRecordSHA256 != prior.factsSHA256 ||
		!schema56PostgresAdminPlaneCrashPhaseFollows(prior.phase, next.phase) {
		return errSchema56PostgresAdminPlaneForwardMarkerResolver
	}
	resolver.record = next
	return nil
}

func (resolver *schema56PostgresAdminPlaneForwardMarkerResolver) currentRecord() (
	schema56PostgresAdminPlaneCrashRecord,
	error,
) {
	if resolver == nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneForwardMarkerResolver
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	if schema56PostgresAdminPlaneValidateCrashRecord(resolver.record, resolver.manifest) != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneForwardMarkerResolver
	}
	return resolver.record, nil
}
