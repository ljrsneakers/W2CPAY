package moneypathfence

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"
)

const (
	testCommandUUID    = "018f3f5d-7c7e-7a00-8000-000000000001"
	testRootUUID       = "018f3f5d-7c7e-7a00-8000-000000000002"
	testOtherUUID      = "018f3f5d-7c7e-7a00-8000-000000000003"
	testDeploymentUUID = "018f3f5d-7c7e-7a00-8000-000000000004"
)

var (
	testBackendStart = time.Date(2026, 8, 4, 1, 0, 0, 123_456_000, time.UTC)
	testLedgerAt     = time.Date(2026, 8, 4, 1, 0, 1, 234_567_000, time.UTC)
	testResolvedAt   = time.Date(2026, 8, 4, 1, 0, 2, 345_678_000, time.UTC)
)

type repositoryStub struct {
	calls          int
	view           CommandView
	err            error
	panicEnabled   bool
	panicValue     any
	cancel         context.CancelFunc
	mutate         func(*databaseResult)
	recomputeProof bool
}

func (stub *repositoryStub) ExecuteOwnerCommand(
	_ context.Context,
	view CommandView,
) (databaseResult, error) {
	stub.calls++
	stub.view = view
	if stub.panicEnabled {
		panic(stub.panicValue)
	}
	if stub.cancel != nil {
		stub.cancel()
	}
	if stub.err != nil {
		return databaseResult{}, stub.err
	}
	result := validDatabaseResultFor(view)
	if stub.mutate != nil {
		stub.mutate(&result)
	}
	if stub.recomputeProof {
		result.LedgerProofDigest = ledgerProofDigest(result)
		result.ResolutionProofDigest = resolutionProofDigest(result)
	}
	return result, nil
}

func mustCommandID(t *testing.T, value string) CommandID {
	t.Helper()
	id, err := ParseCommandID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustRootID(t *testing.T, value string) BusinessRootID {
	t.Helper()
	id, err := ParseBusinessRootID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustRootIdentity(t *testing.T, value string) BusinessRootIdentity {
	t.Helper()
	identity, err := NewBusinessRootIdentity(
		mustRootID(t, value),
		41,
		digest("immutable-root-intent"),
		digest("immutable-root-authority"),
	)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func validCommand(t *testing.T) ManualReviewResolutionCommand {
	t.Helper()
	command, err := NewManualReviewResolutionCommand(
		mustCommandID(t, testCommandUUID),
		mustRootIdentity(t, testRootUUID),
	)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func digest(label string) [sha256.Size]byte { return sha256.Sum256([]byte(label)) }

func mustUUIDBytes(value string) [16]byte {
	parsed, err := parseCanonicalUUID(value)
	if err != nil {
		panic(err)
	}
	return parsed
}

func validDatabaseResultFor(view CommandView) databaseResult {
	descriptor := view.Descriptor()
	result := databaseResult{
		ContractVersion:      ContractVersion,
		ABIVersion:           OwnerCommandABIVersion,
		CommandKind:          descriptor.Kind,
		CommandID:            view.CommandID(),
		RootKind:             descriptor.RootKind,
		RootID:               view.RootID(),
		RootGenerationBefore: view.Root().Generation(),
		RootGenerationAfter:  view.Root().Generation() + 1,
		RootIntentDigest:     view.Root().IntentDigest(),
		RootAuthorityDigest:  view.Root().AuthorityDigest(),
		OwnerCommand:         descriptor.OwnerCommand,
		ResolverCommand:      descriptor.ResolverCommand,
		CommandFingerprint:   view.Fingerprint(),
		ScopeCount:           3,
		ScopeSetDigest:       digest("database-derived-complete-scope-set"),
		TargetCount:          5,
		TargetSetDigest:      digest("database-derived-target-set"),
		MutationCount:        4,
		MutationDigest:       digest("database-derived-mutations"),
		AuditCount:           1,
		AuditDigest:          digest("database-derived-audit"),
		OutboxCount:          1,
		OutboxDigest:         digest("database-derived-outbox"),
		RetryTraceDigest:     digest("database-derived-retry-trace"),
		ExecutedOn: AuthoritySnapshot{
			BackendPID:           1234,
			BackendStart:         testBackendStart,
			TransactionStartedAt: testBackendStart.Add(100 * time.Millisecond),
			DatabaseOID:          16384,
			DatabaseDeploymentID: mustUUIDBytes(testDeploymentUUID),
			SystemIdentifier:     7520086580912389001,
			PrimaryEpoch:         7,
			PrimaryLeaseDigest:   digest("externally-fenced-primary-lease"),
			TimelineID:           3,
			ObservedWALLSN:       8192,
			TransactionID:        9001,
			SessionUser:          descriptor.RequiredSessionUser,
			CurrentUser:          descriptor.RequiredCurrentUser,
			Isolation:            descriptor.Isolation,
			SynchronousCommit:    RequiredSynchronousCommit,
			RowSecurity:          true,
			SearchPath:           descriptor.CanonicalSearchPath,
		},
		ResolvedOn: AuthoritySnapshot{
			BackendPID:           4321,
			BackendStart:         testBackendStart.Add(time.Second),
			TransactionStartedAt: testLedgerAt.Add(10 * time.Microsecond),
			DatabaseOID:          16384,
			DatabaseDeploymentID: mustUUIDBytes(testDeploymentUUID),
			SystemIdentifier:     7520086580912389001,
			PrimaryEpoch:         7,
			PrimaryLeaseDigest:   digest("externally-fenced-primary-lease"),
			TimelineID:           3,
			ObservedWALLSN:       16384,
			TransactionID:        9002,
			SessionUser:          descriptor.RequiredResolverSessionUser,
			CurrentUser:          descriptor.RequiredCurrentUser,
			Isolation:            descriptor.ResolverIsolation,
			SynchronousCommit:    RequiredSynchronousCommit,
			ReadOnly:             true,
			RowSecurity:          true,
			SearchPath:           descriptor.CanonicalSearchPath,
		},
		Durability: DurabilityWitness{
			DatabaseDeploymentID:        mustUUIDBytes(testDeploymentUUID),
			SystemIdentifier:            7520086580912389001,
			PrimaryEpoch:                7,
			PrimaryLeaseDigest:          digest("externally-fenced-primary-lease"),
			TimelineID:                  3,
			TimelineAncestryDigest:      digest("reviewed-timeline-ancestry"),
			CommitWALLSN:                12288,
			CommitMarkerDigest:          digest("transactional-commit-marker"),
			SynchronousStandbySetDigest: digest("synchronous-standby-identities-and-policy"),
			RequiredStandbyQuorum:       2,
			ConfirmedStandbyCount:       2,
			MinimumStandbyApplyLSN:      14336,
			FencingAuthorityDigest:      digest("external-fencing-authority"),
			FencingAuthorityKeyVersion:  9,
			LeaseValidFrom:              testBackendStart.Add(50 * time.Millisecond),
			LeaseValidUntil:             testResolvedAt.Add(time.Minute),
			ValidatedAt:                 testResolvedAt.Add(-time.Microsecond),
			ExternalAttestationDigest:   digest("verified-external-durability-attestation"),
		},
		AttemptCount:           1,
		IdempotencyLedgerBound: true,
		CommitStatus:           CommitStatusCommitted,
		ResolutionMode:         ResolutionAcknowledgedCommitLedger,
		LedgerRecordedAt:       testLedgerAt,
		ResolvedAt:             testResolvedAt,
	}
	result.LedgerProofDigest = ledgerProofDigest(result)
	result.ResolutionProofDigest = resolutionProofDigest(result)
	return result
}

func TestExecutorAcceptsExactDatabaseLedgerProof(t *testing.T) {
	repository := &repositoryStub{}
	executor, err := newExecutor(repository)
	if err != nil {
		t.Fatal(err)
	}
	command := validCommand(t)
	receipt, err := executor.execute(context.Background(), command)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := repository.view.Descriptor()
	if repository.calls != 1 || descriptor.Kind != CommandManualReviewResolution ||
		descriptor.RootKind != RootManualReviewCase ||
		repository.view.CommandID() != mustCommandID(t, testCommandUUID) ||
		repository.view.RootID() != mustRootID(t, testRootUUID) ||
		repository.view.Root().Generation() != 41 {
		t.Fatalf("unexpected invocation: calls=%d descriptor=%+v", repository.calls, descriptor)
	}
	if receipt.CommandKind != descriptor.Kind || receipt.CommandID != repository.view.CommandID() ||
		receipt.RootKind != descriptor.RootKind || receipt.RootID != repository.view.RootID() ||
		receipt.RootGenerationBefore != 41 || receipt.RootGenerationAfter != 42 ||
		!sameDigest(receipt.RootIntentDigest, repository.view.Root().IntentDigest()) ||
		!sameDigest(receipt.RootAuthorityDigest, repository.view.Root().AuthorityDigest()) ||
		receipt.OwnerCommand != descriptor.OwnerCommand ||
		receipt.ResolverCommand != descriptor.ResolverCommand ||
		receipt.ScopeCount != 3 || receipt.TargetCount != 5 || receipt.MutationCount != 4 ||
		receipt.AuditCount != 1 || receipt.OutboxCount != 1 || receipt.AttemptCount != 1 ||
		receipt.Durability.CommitWALLSN != 12288 ||
		receipt.Durability.RequiredStandbyQuorum != 2 ||
		receipt.Durability.ConfirmedStandbyCount != 2 ||
		!receipt.IdempotencyLedgerBound || receipt.CommitStatus != CommitStatusCommitted ||
		receipt.ResolutionMode != ResolutionAcknowledgedCommitLedger ||
		!receipt.LedgerRecordedAt.Equal(testLedgerAt) || !receipt.ResolvedAt.Equal(testResolvedAt) ||
		!nonzeroDigest(receipt.LedgerProofDigest) ||
		!nonzeroDigest(receipt.ResolutionProofDigest) {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
}

func TestPublicShapeCannotExpressOperationOrAssetScope(t *testing.T) {
	if reflect.TypeOf(executor{}).Name() != "executor" {
		t.Fatal("generic money-path executor became an exported capability")
	}
	commandInterface := reflect.TypeOf((*Command)(nil)).Elem()
	if commandInterface.NumMethod() != 1 || commandInterface.Method(0).PkgPath == "" {
		t.Fatalf("Command is not sealed by one unexported method: %v", commandInterface)
	}
	for _, value := range []any{
		DiscoveryPromotionCommand{},
		ChainAssetConfigurationCommand{},
		ActivationRevocationCommand{},
		ActivationImpactContainmentCommand{},
		CommandView{},
	} {
		typeOfValue := reflect.TypeOf(value)
		for index := range typeOfValue.NumField() {
			field := typeOfValue.Field(index)
			if field.PkgPath == "" {
				t.Fatalf("%s exposes caller-writable field %s", typeOfValue, field.Name)
			}
			if field.Type.Kind() == reflect.Slice || field.Type.Kind() == reflect.Map {
				t.Fatalf("%s carries caller-selected collection field %s", typeOfValue, field.Name)
			}
		}
	}
	repositoryInterface := reflect.TypeOf((*Repository)(nil)).Elem()
	if repositoryInterface.NumMethod() != 1 ||
		repositoryInterface.Method(0).Name != "ExecuteOwnerCommand" {
		t.Fatalf("Repository exposes a multi-call or callback ABI: %v", repositoryInterface)
	}
	resultType := repositoryInterface.Method(0).Type.Out(0)
	if resultType.Name() != "databaseResult" || resultType.PkgPath() == "" {
		t.Fatalf("Repository result is externally forgeable: %v", resultType)
	}
}

func TestRegistryIsSingleSourceAndCoversAuditedWriterRoots(t *testing.T) {
	descriptors := RegisteredCommandDescriptors()
	if len(descriptors) != 19 || !validateRegistry() {
		t.Fatal("registry is empty or invalid")
	}
	seenKinds := make(map[CommandKind]bool, len(descriptors))
	seenRoots := make(map[RootKind]bool, len(descriptors))
	seenExecutorLogins := make(map[string]bool, len(descriptors))
	for _, descriptor := range descriptors {
		if seenKinds[descriptor.Kind] {
			t.Fatalf("duplicate command kind %s", descriptor.Kind)
		}
		seenKinds[descriptor.Kind] = true
		seenRoots[descriptor.RootKind] = true
		seenExecutorLogins[descriptor.RequiredSessionUser] = true
		if descriptor.Isolation != IsolationSerializable ||
			descriptor.ResolverIsolation != IsolationReadCommitted ||
			descriptor.RequiredResolverSessionUser != RequiredResolverSessionUser ||
			descriptor.RequiredSessionUser == descriptor.RequiredResolverSessionUser ||
			descriptor.CanonicalSearchPath != "pg_catalog, pg_temp" ||
			descriptor.MaximumAttempts != MaximumRetryAttempts ||
			descriptor.RetrySQLStates != [2]string{SQLStateSerializationFailure, SQLStateDeadlockDetected} ||
			descriptor.MinimumTargetCount == 0 ||
			descriptor.MinimumMutationCount == 0 ||
			descriptor.MinimumAuditCount == 0 ||
			descriptor.MinimumOutboxCount == 0 ||
			!descriptor.RequiresIdempotencyLedger ||
			!descriptor.RequiresAuthoritativeScope {
			t.Fatalf("unsafe registry descriptor: %+v", descriptor)
		}
	}
	if len(seenExecutorLogins) != 11 {
		t.Fatalf("money-path capabilities were not split by responsibility: %v", seenExecutorLogins)
	}
	// These are audit-domain assertions, not a copied list of CommandKind values.
	for _, requiredRoot := range []RootKind{
		RootChainAsset,
		RootActivationAttestation,
		RootActivationImpactAssessment,
		RootWallet,
		RootPaymentIntent,
	} {
		if !seenRoots[requiredRoot] {
			t.Fatalf("audited writer root is absent: %s", requiredRoot)
		}
	}
	// A caller receives a copy and cannot mutate the registry.
	descriptors[0].OwnerCommand = "public.attacker"
	if RegisteredCommandDescriptors()[0].OwnerCommand == "public.attacker" {
		t.Fatal("registry copy was mutable")
	}
}

func TestZeroOrTypedNilCommandsFailBeforeRepository(t *testing.T) {
	repository := &repositoryStub{}
	executor, _ := newExecutor(repository)
	var zero ManualReviewResolutionCommand
	if _, err := executor.execute(context.Background(), zero); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("zero command err=%v", err)
	}
	var typedNil *ManualReviewResolutionCommand
	if _, err := executor.execute(context.Background(), typedNil); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("typed nil command err=%v", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository called %d times", repository.calls)
	}
}

func TestCommandAndRootUUIDsAreDistinctStrongTypes(t *testing.T) {
	commandID := mustCommandID(t, testCommandUUID)
	rootID := mustRootID(t, testRootUUID)
	root := mustRootIdentity(t, testRootUUID)
	if commandID.String() != testCommandUUID || rootID.String() != testRootUUID {
		t.Fatalf("UUID round trip failed: %s %s", commandID.String(), rootID.String())
	}
	for _, value := range []string{
		"00000000-0000-0000-0000-000000000000",
		"018F3F5D-7C7E-7A00-8000-000000000001",
		"not-a-uuid",
	} {
		if _, err := ParseCommandID(value); !errors.Is(err, ErrInvalidCommand) {
			t.Fatalf("invalid command UUID accepted: %q err=%v", value, err)
		}
		if _, err := ParseBusinessRootID(value); !errors.Is(err, ErrInvalidCommand) {
			t.Fatalf("invalid root UUID accepted: %q err=%v", value, err)
		}
	}
	if _, err := NewManualReviewResolutionCommand(CommandID{}, root); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("zero command ID accepted: %v", err)
	}
	if _, err := NewManualReviewResolutionCommand(commandID, BusinessRootIdentity{}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("zero root identity accepted: %v", err)
	}
	for name, build := range map[string]func() (BusinessRootIdentity, error){
		"zero-generation": func() (BusinessRootIdentity, error) {
			return NewBusinessRootIdentity(rootID, 0, digest("intent"), digest("authority"))
		},
		"zero-intent": func() (BusinessRootIdentity, error) {
			return NewBusinessRootIdentity(rootID, 1, [sha256.Size]byte{}, digest("authority"))
		},
		"zero-authority": func() (BusinessRootIdentity, error) {
			return NewBusinessRootIdentity(rootID, 1, digest("intent"), [sha256.Size]byte{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := build(); !errors.Is(err, ErrInvalidCommand) {
				t.Fatalf("invalid root identity accepted: %v", err)
			}
		})
	}
}

func TestDatabaseProofBindsCommandKindIDRootAndOwnerABI(t *testing.T) {
	otherCommandID := mustCommandID(t, testOtherUUID)
	otherRootID := mustRootID(t, testOtherUUID)
	tests := map[string]func(*databaseResult){
		"contract-version": func(result *databaseResult) { result.ContractVersion++ },
		"abi-version":      func(result *databaseResult) { result.ABIVersion++ },
		"kind":             func(result *databaseResult) { result.CommandKind = CommandDiscoveryPromotion },
		"command-id":       func(result *databaseResult) { result.CommandID = otherCommandID },
		"root-kind":        func(result *databaseResult) { result.RootKind = RootInvoice },
		"root-id":          func(result *databaseResult) { result.RootID = otherRootID },
		"root-generation-before": func(result *databaseResult) {
			result.RootGenerationBefore++
		},
		"root-generation-not-advanced": func(result *databaseResult) {
			result.RootGenerationAfter = result.RootGenerationBefore
		},
		"root-intent": func(result *databaseResult) {
			result.RootIntentDigest = digest("other-root-intent")
		},
		"root-authority": func(result *databaseResult) {
			result.RootAuthorityDigest = digest("other-root-authority")
		},
		"owner-command":    func(result *databaseResult) { result.OwnerCommand = "payments.other_owner_v1" },
		"resolver-command": func(result *databaseResult) { result.ResolverCommand = "public.resolve_v1" },
		"fingerprint":      func(result *databaseResult) { result.CommandFingerprint = digest("other-command") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{mutate: mutate, recomputeProof: true}
			executor, _ := newExecutor(repository)
			if _, err := executor.execute(context.Background(), validCommand(t)); !errors.Is(err, ErrInvalidDatabaseProof) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestArbitraryNonzeroFingerprintOrSplicedProofCannotSucceed(t *testing.T) {
	tests := map[string]func(*databaseResult){
		"target-with-old-ledger-proof": func(result *databaseResult) {
			result.TargetSetDigest = digest("attacker-selected-nonzero-target")
		},
		"ledger-proof": func(result *databaseResult) {
			result.LedgerProofDigest = digest("spliced-ledger-proof")
		},
		"resolution-proof": func(result *databaseResult) {
			result.ResolutionProofDigest = digest("spliced-resolution-proof")
		},
		"durability-with-old-resolution-proof": func(result *databaseResult) {
			result.Durability.CommitWALLSN++
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{mutate: mutate}
			executor, _ := newExecutor(repository)
			if _, err := executor.execute(context.Background(), validCommand(t)); !errors.Is(err, ErrInvalidDatabaseProof) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestDatabaseProofBindsAuthorityAndSecurityGUCs(t *testing.T) {
	tests := map[string]func(*databaseResult){
		"backend":            func(result *databaseResult) { result.ExecutedOn.BackendPID = 0 },
		"transaction":        func(result *databaseResult) { result.ExecutedOn.TransactionID = 0 },
		"session-user":       func(result *databaseResult) { result.ExecutedOn.SessionUser = "w2cpay_api" },
		"current-user":       func(result *databaseResult) { result.ExecutedOn.CurrentUser = "w2cpay_api" },
		"isolation":          func(result *databaseResult) { result.ExecutedOn.Isolation = IsolationReadCommitted },
		"read-only":          func(result *databaseResult) { result.ExecutedOn.ReadOnly = true },
		"row-security":       func(result *databaseResult) { result.ExecutedOn.RowSecurity = false },
		"execution-recovery": func(result *databaseResult) { result.ExecutedOn.InRecovery = true },
		"search-path":        func(result *databaseResult) { result.ExecutedOn.SearchPath = "pg_catalog, public" },
		"resolver-isolation": func(result *databaseResult) {
			result.ResolvedOn.Isolation = IsolationSerializable
		},
		"resolver-read-write": func(result *databaseResult) { result.ResolvedOn.ReadOnly = false },
		"resolver-session":    func(result *databaseResult) { result.ResolvedOn.SessionUser = "w2cpay_api" },
		"resolver-uses-executor-session": func(result *databaseResult) {
			result.ResolvedOn.SessionUser = result.ExecutedOn.SessionUser
		},
		"resolver-recovery": func(result *databaseResult) { result.ResolvedOn.InRecovery = true },
		"resolver-other-database": func(result *databaseResult) {
			result.ResolvedOn.DatabaseOID++
		},
		"deployment-id-zero": func(result *databaseResult) {
			result.ExecutedOn.DatabaseDeploymentID = [16]byte{}
		},
		"resolver-other-deployment": func(result *databaseResult) {
			result.ResolvedOn.DatabaseDeploymentID = mustUUIDBytes(testOtherUUID)
		},
		"resolver-same-backend": func(result *databaseResult) {
			result.ResolvedOn.BackendPID = result.ExecutedOn.BackendPID
			result.ResolvedOn.BackendStart = result.ExecutedOn.BackendStart
		},
		"resolver-same-xid": func(result *databaseResult) {
			result.ResolvedOn.TransactionID = result.ExecutedOn.TransactionID
		},
		"system-identifier-zero": func(result *databaseResult) {
			result.ExecutedOn.SystemIdentifier = 0
		},
		"resolver-other-cluster": func(result *databaseResult) {
			result.ResolvedOn.SystemIdentifier++
		},
		"primary-epoch-zero": func(result *databaseResult) {
			result.ExecutedOn.PrimaryEpoch = 0
		},
		"resolver-other-primary-epoch": func(result *databaseResult) {
			result.ResolvedOn.PrimaryEpoch++
		},
		"primary-lease-zero": func(result *databaseResult) {
			result.ExecutedOn.PrimaryLeaseDigest = [sha256.Size]byte{}
		},
		"resolver-other-primary-lease": func(result *databaseResult) {
			result.ResolvedOn.PrimaryLeaseDigest = digest("other-primary-lease")
		},
		"timeline-zero": func(result *databaseResult) { result.ExecutedOn.TimelineID = 0 },
		"resolver-other-timeline": func(result *databaseResult) {
			result.ResolvedOn.TimelineID++
		},
		"wal-position-zero": func(result *databaseResult) {
			result.ExecutedOn.ObservedWALLSN = 0
		},
		"resolver-wal-regression": func(result *databaseResult) {
			result.ResolvedOn.ObservedWALLSN = result.ExecutedOn.ObservedWALLSN - 1
		},
		"synchronous-commit": func(result *databaseResult) {
			result.ExecutedOn.SynchronousCommit = "on"
		},
		"resolver-synchronous-commit": func(result *databaseResult) {
			result.ResolvedOn.SynchronousCommit = "off"
		},
		"execution-start-after-ledger": func(result *databaseResult) {
			result.ExecutedOn.BackendStart = result.LedgerRecordedAt.Add(time.Microsecond)
		},
		"resolver-start-after-resolution": func(result *databaseResult) {
			result.ResolvedOn.BackendStart = result.ResolvedAt.Add(time.Microsecond)
		},
		"execution-transaction-start-after-ledger": func(result *databaseResult) {
			result.ExecutedOn.TransactionStartedAt = result.LedgerRecordedAt.Add(time.Microsecond)
		},
		"resolver-transaction-start-before-ledger": func(result *databaseResult) {
			result.ResolvedOn.TransactionStartedAt = result.LedgerRecordedAt.Add(-time.Microsecond)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{mutate: mutate, recomputeProof: true}
			executor, _ := newExecutor(repository)
			if _, err := executor.execute(context.Background(), validCommand(t)); !errors.Is(err, ErrInvalidDatabaseProof) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestResolutionProofRequiresIndependentDurabilityWitness(t *testing.T) {
	tests := map[string]func(*databaseResult){
		"deployment": func(result *databaseResult) {
			result.Durability.DatabaseDeploymentID = mustUUIDBytes(testOtherUUID)
		},
		"system": func(result *databaseResult) { result.Durability.SystemIdentifier++ },
		"epoch":  func(result *databaseResult) { result.Durability.PrimaryEpoch++ },
		"lease": func(result *databaseResult) {
			result.Durability.PrimaryLeaseDigest = digest("other-lease")
		},
		"timeline": func(result *databaseResult) { result.Durability.TimelineID++ },
		"timeline-ancestry-empty": func(result *databaseResult) {
			result.Durability.TimelineAncestryDigest = [sha256.Size]byte{}
		},
		"commit-not-after-owner-sample": func(result *databaseResult) {
			result.Durability.CommitWALLSN = result.ExecutedOn.ObservedWALLSN
		},
		"resolver-before-commit": func(result *databaseResult) {
			result.ResolvedOn.ObservedWALLSN = result.Durability.CommitWALLSN - 1
		},
		"commit-marker-empty": func(result *databaseResult) {
			result.Durability.CommitMarkerDigest = [sha256.Size]byte{}
		},
		"standby-set-empty": func(result *databaseResult) {
			result.Durability.SynchronousStandbySetDigest = [sha256.Size]byte{}
		},
		"quorum-zero": func(result *databaseResult) {
			result.Durability.RequiredStandbyQuorum = 0
		},
		"quorum-not-met": func(result *databaseResult) {
			result.Durability.ConfirmedStandbyCount = result.Durability.RequiredStandbyQuorum - 1
		},
		"standby-not-applied": func(result *databaseResult) {
			result.Durability.MinimumStandbyApplyLSN = result.Durability.CommitWALLSN - 1
		},
		"fencing-authority-empty": func(result *databaseResult) {
			result.Durability.FencingAuthorityDigest = [sha256.Size]byte{}
		},
		"fencing-key-version-zero": func(result *databaseResult) {
			result.Durability.FencingAuthorityKeyVersion = 0
		},
		"lease-started-after-command": func(result *databaseResult) {
			result.Durability.LeaseValidFrom = result.ExecutedOn.TransactionStartedAt.Add(time.Microsecond)
		},
		"lease-expired-before-resolution": func(result *databaseResult) {
			result.Durability.LeaseValidUntil = result.ResolvedAt.Add(-time.Microsecond)
		},
		"validation-before-ledger": func(result *databaseResult) {
			result.Durability.ValidatedAt = result.LedgerRecordedAt.Add(-time.Microsecond)
		},
		"validation-after-resolution": func(result *databaseResult) {
			result.Durability.ValidatedAt = result.ResolvedAt.Add(time.Microsecond)
		},
		"attestation-empty": func(result *databaseResult) {
			result.Durability.ExternalAttestationDigest = [sha256.Size]byte{}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{mutate: mutate, recomputeProof: true}
			executor, _ := newExecutor(repository)
			if _, err := executor.execute(context.Background(), validCommand(t)); !errors.Is(err, ErrInvalidDatabaseProof) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestDatabaseProofRequiresCommittedLedgerResolution(t *testing.T) {
	tests := map[string]func(*databaseResult){
		"scope-empty": func(result *databaseResult) { result.ScopeCount = 0 },
		"scope-over-limit": func(result *databaseResult) {
			result.ScopeCount = MaximumDerivedScopes + 1
		},
		"target-empty": func(result *databaseResult) { result.TargetCount = 0 },
		"target-over-limit": func(result *databaseResult) {
			result.TargetCount = MaximumDerivedTargets + 1
		},
		"mutation-empty": func(result *databaseResult) { result.MutationCount = 0 },
		"mutation-over-limit": func(result *databaseResult) {
			result.MutationCount = MaximumMutations + 1
		},
		"audit-empty": func(result *databaseResult) { result.AuditCount = 0 },
		"audit-over-limit": func(result *databaseResult) {
			result.AuditCount = MaximumAuditEntries + 1
		},
		"outbox-empty": func(result *databaseResult) { result.OutboxCount = 0 },
		"outbox-over-limit": func(result *databaseResult) {
			result.OutboxCount = MaximumOutboxEntries + 1
		},
		"ledger-unbound": func(result *databaseResult) { result.IdempotencyLedgerBound = false },
		"unknown-status": func(result *databaseResult) { result.CommitStatus = "UNKNOWN" },
		"unknown-mode":   func(result *databaseResult) { result.ResolutionMode = "UNRESOLVED" },
		"attempt-zero":   func(result *databaseResult) { result.AttemptCount = 0 },
		"attempt-over": func(result *databaseResult) {
			result.AttemptCount = MaximumRetryAttempts + 1
		},
		"unapproved-retry": func(result *databaseResult) {
			result.AttemptCount = 2
			result.RetrySQLStates[0] = "08006"
		},
		"retry-without-attempt": func(result *databaseResult) {
			result.RetrySQLStates[0] = SQLStateSerializationFailure
		},
		"time-reversed": func(result *databaseResult) { result.ResolvedAt = testLedgerAt.Add(-time.Microsecond) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{mutate: mutate, recomputeProof: true}
			executor, _ := newExecutor(repository)
			if _, err := executor.execute(context.Background(), validCommand(t)); !errors.Is(err, ErrInvalidDatabaseProof) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestAmbiguousCommitSucceedsOnlyWithExactLedgerProof(t *testing.T) {
	repository := &repositoryStub{
		mutate: func(result *databaseResult) {
			result.ResolutionMode = ResolutionAmbiguousCommitLedger
			result.AttemptCount = 2
			result.RetrySQLStates[0] = SQLStateSerializationFailure
		},
		recomputeProof: true,
	}
	executor, _ := newExecutor(repository)
	receipt, err := executor.execute(context.Background(), validCommand(t))
	if err != nil || receipt.ResolutionMode != ResolutionAmbiguousCommitLedger ||
		receipt.AttemptCount != 2 {
		t.Fatalf("receipt=%+v err=%v", receipt, err)
	}
}

func TestCancellationAndUnknownCommitFailClosedWithoutApplicationRetry(t *testing.T) {
	t.Run("cancelled-before-call", func(t *testing.T) {
		repository := &repositoryStub{}
		executor, _ := newExecutor(repository)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := executor.execute(ctx, validCommand(t)); !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v", err)
		}
		if repository.calls != 0 {
			t.Fatalf("repository calls=%d", repository.calls)
		}
	})
	t.Run("committed-proof-wins-cancellation-race", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		repository := &repositoryStub{cancel: cancel}
		executor, _ := newExecutor(repository)
		receipt, err := executor.execute(ctx, validCommand(t))
		if err != nil || receipt.CommitStatus != CommitStatusCommitted || repository.calls != 1 {
			t.Fatalf("receipt=%+v err=%v calls=%d", receipt, err, repository.calls)
		}
	})
	t.Run("invalid-proof-plus-cancellation-preserves-both", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		repository := &repositoryStub{
			cancel: cancel,
			mutate: func(result *databaseResult) {
				result.TargetSetDigest = digest("invalid-after-cancel")
			},
		}
		executor, _ := newExecutor(repository)
		receipt, err := executor.execute(ctx, validCommand(t))
		if !errors.Is(err, ErrInvalidDatabaseProof) || !errors.Is(err, context.Canceled) ||
			receipt != (Receipt{}) || repository.calls != 1 {
			t.Fatalf("receipt=%+v err=%v calls=%d", receipt, err, repository.calls)
		}
	})
	t.Run("unknown-commit", func(t *testing.T) {
		repository := &repositoryStub{err: ErrCommitOutcomeUnknown}
		executor, _ := newExecutor(repository)
		receipt, err := executor.execute(context.Background(), validCommand(t))
		if !errors.Is(err, ErrCommitOutcomeUnknown) || receipt != (Receipt{}) || repository.calls != 1 {
			t.Fatalf("receipt=%+v err=%v calls=%d", receipt, err, repository.calls)
		}
	})
	t.Run("unknown-commit-plus-cancellation-preserves-both", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		repository := &repositoryStub{err: ErrCommitOutcomeUnknown, cancel: cancel}
		executor, _ := newExecutor(repository)
		receipt, err := executor.execute(ctx, validCommand(t))
		if !errors.Is(err, ErrCommitOutcomeUnknown) || !errors.Is(err, context.Canceled) ||
			receipt != (Receipt{}) || repository.calls != 1 {
			t.Fatalf("receipt=%+v err=%v calls=%d", receipt, err, repository.calls)
		}
	})
	t.Run("repository-panic", func(t *testing.T) {
		repository := &repositoryStub{panicEnabled: true, panicValue: "commit transport panic"}
		executor, _ := newExecutor(repository)
		receipt, err := executor.execute(context.Background(), validCommand(t))
		if !errors.Is(err, ErrCommitOutcomeUnknown) || receipt != (Receipt{}) || repository.calls != 1 {
			t.Fatalf("receipt=%+v err=%v calls=%d", receipt, err, repository.calls)
		}
	})
	t.Run("repository-panic-nil", func(t *testing.T) {
		repository := &repositoryStub{panicEnabled: true}
		executor, _ := newExecutor(repository)
		receipt, err := executor.execute(context.Background(), validCommand(t))
		if !errors.Is(err, ErrCommitOutcomeUnknown) || receipt != (Receipt{}) || repository.calls != 1 {
			t.Fatalf("receipt=%+v err=%v calls=%d", receipt, err, repository.calls)
		}
	})
	t.Run("retry-exhausted-is-not-retried-by-executor", func(t *testing.T) {
		repository := &repositoryStub{err: ErrRetryExhausted}
		executor, _ := newExecutor(repository)
		if _, err := executor.execute(context.Background(), validCommand(t)); !errors.Is(err, ErrRetryExhausted) {
			t.Fatalf("err=%v", err)
		}
		if repository.calls != 1 {
			t.Fatalf("executor retried repository %d times", repository.calls)
		}
	})
}

func TestExecutorRejectsNilDependencies(t *testing.T) {
	if _, err := newExecutor(nil); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("nil repository err=%v", err)
	}
	var typedNil *repositoryStub
	if _, err := newExecutor(typedNil); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("typed nil repository err=%v", err)
	}
	repository := &repositoryStub{}
	executor, _ := newExecutor(repository)
	if _, err := executor.execute(nil, validCommand(t)); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("nil context err=%v", err)
	}
}
