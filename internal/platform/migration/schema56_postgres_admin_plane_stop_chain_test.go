package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneTracingClusterDrainExecutor struct {
	inner schema56PostgresClusterBackendDrainExecutor
	once  sync.Once
	trace func(string)
}

type schema56PostgresAdminPlaneStopChainStageSourceFake struct {
	connectionDependencies   schema56DatabaseConnectionFencePostgresDependenciesCandidate
	clusterDependencies      schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate
	clusterDrainDependencies schema56PostgresClusterBackendDrainPostgresDependenciesCandidate
	roleACLDependencies      schema56PostgresRoleACLFencePostgresDependenciesCandidate
	connectionErr            error
	clusterErr               error
	clusterDrainErr          error
	preRoleSchema55AuditErr  error
	roleACLErr               error
	trace                    func(string)
}

func (source *schema56PostgresAdminPlaneStopChainStageSourceFake) connection(
	context.Context,
	*schema56PostgresControlPlane,
) (schema56DatabaseConnectionFencePostgresDependenciesCandidate, error) {
	return source.connectionDependencies, source.connectionErr
}

func (source *schema56PostgresAdminPlaneStopChainStageSourceFake) clusterAdmission(
	context.Context,
	*schema56PostgresControlPlane,
	schema56DatabaseConnectionFenceReceipt,
) (schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate, error) {
	return source.clusterDependencies, source.clusterErr
}

func (source *schema56PostgresAdminPlaneStopChainStageSourceFake) clusterDrain(
	context.Context,
	*schema56PostgresControlPlane,
	schema56PostgresClusterAdmissionFenceReceipt,
) (schema56PostgresClusterBackendDrainPostgresDependenciesCandidate, error) {
	return source.clusterDrainDependencies, source.clusterDrainErr
}

func (source *schema56PostgresAdminPlaneStopChainStageSourceFake) preRoleSchema55Audit(
	_ context.Context,
	_ *schema56PostgresControlPlane,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	drain schema56PostgresClusterBackendDrainReceipt,
) (schema56PostgresAdminPlanePreRoleSchema55AuditEvidence, error) {
	if source.preRoleSchema55AuditErr != nil {
		return schema56PostgresAdminPlanePreRoleSchema55AuditEvidence{}, source.preRoleSchema55AuditErr
	}
	if source.trace != nil {
		source.trace("pre-role-schema55-audit")
	}
	audit := schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{
		deploymentIdentitySHA256: selector.deploymentRootSHA256,
		clusterIdentitySHA256:    sha256.Sum256([]byte("test-pre-role-cluster-identity")),
		restoreManifestSHA256:    sha256.Sum256([]byte("test-pre-role-restore-manifest")),
		activationGeneration:     selector.generation,
		revocationSHA256:         sha256.Sum256([]byte("test-pre-role-revocation")),
		recoverySHA256:           sha256.Sum256([]byte("test-pre-role-recovery")),
		businessFingerprint:      sha256.Sum256([]byte("test-pre-role-business")),
		authorityFingerprint:     sha256.Sum256([]byte("test-pre-role-authority")),
	}
	audit.factsSHA256 = schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidenceSHA256(audit)
	evidence := schema56PostgresAdminPlanePreRoleSchema55AuditEvidence{
		selectorSHA256:     schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		leaseSHA256:        lease.factsSHA256,
		clusterDrainSHA256: drain.factsSHA256,
		audit:              audit,
	}
	evidence.factsSHA256 = schema56PostgresAdminPlanePreRoleSchema55AuditEvidenceSHA256(evidence)
	return evidence, nil
}

func (source *schema56PostgresAdminPlaneStopChainStageSourceFake) roleACL(
	context.Context,
	*schema56PostgresControlPlane,
	schema56DatabaseConnectionFenceReceipt,
	schema56PostgresClusterAdmissionFenceReceipt,
	schema56PostgresClusterBackendDrainReceipt,
	schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) (schema56PostgresRoleACLFencePostgresDependenciesCandidate, error) {
	return source.roleACLDependencies, source.roleACLErr
}

func (executor *schema56PostgresAdminPlaneTracingClusterDrainExecutor) mark() {
	executor.once.Do(func() {
		if executor.trace != nil {
			executor.trace("cluster-drain")
		}
	})
}

func (executor *schema56PostgresAdminPlaneTracingClusterDrainExecutor) ReadFreshAllowlistedSessions(
	ctx context.Context,
) ([]schema56PostgresClusterBackendDrainLiveSession, error) {
	executor.mark()
	return executor.inner.ReadFreshAllowlistedSessions(ctx)
}

func (executor *schema56PostgresAdminPlaneTracingClusterDrainExecutor) ObserveFreshClusterBackendDrainRound(
	ctx context.Context,
	statement string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainObservation, error) {
	return executor.inner.ObserveFreshClusterBackendDrainRound(ctx, statement, arguments...)
}

func (executor *schema56PostgresAdminPlaneTracingClusterDrainExecutor) SignalExactClusterBackendCandidate(
	ctx context.Context,
	statement string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainSignalObservation, error) {
	return executor.inner.SignalExactClusterBackendCandidate(ctx, statement, arguments...)
}

func (executor *schema56PostgresAdminPlaneTracingClusterDrainExecutor) WaitForNextClusterBackendDrainRound(
	ctx context.Context,
	duration time.Duration,
) error {
	return executor.inner.WaitForNextClusterBackendDrainRound(ctx, duration)
}

func TestSchema56PostgresAdminPlaneStopChainRunsExactTypedOrder(t *testing.T) {
	t.Parallel()

	var traceMu sync.Mutex
	var trace []string
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, func(stage string) {
		traceMu.Lock()
		trace = append(trace, stage)
		traceMu.Unlock()
	})
	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	credentialHBA := schema56PostgresExternalAdminPlaneValidCredentialHBAReceipt(t, selector, lease)
	evidence, err := chain.run(context.Background(), lease, credentialHBA)
	if err != nil {
		t.Fatalf("run error = %v, trace = %v", err, trace)
	}
	if err := schema56PostgresAdminPlaneValidateStoppedEvidence(evidence); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"connection", "cluster-admission", "cluster-drain", "classifier", "pre-role-schema55-audit", "role-acl",
	}
	if !reflect.DeepEqual(trace, want) {
		t.Fatalf("trace = %v, want %v", trace, want)
	}
}

func TestSchema56PostgresAdminPlaneStopChainProductionStageSourceRejectsIncompleteInputs(t *testing.T) {
	source := schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate{}
	ctx := context.Background()
	if _, err := source.connection(ctx, nil); err == nil {
		t.Fatal("production connection stage accepted a missing control plane")
	}
	if _, err := source.clusterAdmission(
		ctx,
		nil,
		schema56DatabaseConnectionFenceReceipt{},
	); err == nil {
		t.Fatal("production admission stage accepted incomplete inputs")
	}
	if _, err := source.clusterDrain(
		ctx,
		nil,
		schema56PostgresClusterAdmissionFenceReceipt{},
	); err == nil {
		t.Fatal("production drain stage accepted incomplete inputs")
	}
	if _, err := source.preRoleSchema55Audit(
		ctx,
		nil,
		schema56PostgresExternalAdminPlaneSelector{},
		schema56PostgresExternalAdminPlaneLeaseEvidence{},
		schema56PostgresClusterBackendDrainReceipt{},
	); err == nil {
		t.Fatal("production pre-role Schema55 audit accepted incomplete inputs")
	}
	if _, err := source.roleACL(
		ctx,
		nil,
		schema56DatabaseConnectionFenceReceipt{},
		schema56PostgresClusterAdmissionFenceReceipt{},
		schema56PostgresClusterBackendDrainReceipt{},
		schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
	); err == nil {
		t.Fatal("production role/ACL stage accepted incomplete inputs")
	}
}

func TestSchema56PostgresAdminPlaneStopChainFailsClosedAtEveryStage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*schema56PostgresAdminPlaneStopChainCandidate)
		trace  []string
	}{
		{name: "connection source error", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				connectionErr = errors.New("connection source refused")
		}, trace: []string{"credential-fence", "hba-fence"}},
		{name: "connection", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				connectionDependencies.resolverA = nil
		}, trace: []string{"credential-fence", "hba-fence"}},
		{name: "cluster admission source error", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				clusterErr = errors.New("cluster admission source refused")
		}, trace: []string{"credential-fence", "hba-fence", "connection"}},
		{name: "cluster admission", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				clusterDependencies.executor = nil
		}, trace: []string{"credential-fence", "hba-fence", "connection"}},
		{name: "cluster drain source error", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				clusterDrainErr = errors.New("cluster drain source refused")
		}, trace: []string{"credential-fence", "hba-fence", "connection", "cluster-admission"}},
		{name: "cluster drain", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				clusterDrainDependencies.executor = nil
		}, trace: []string{"credential-fence", "hba-fence", "connection", "cluster-admission"}},
		{name: "classifier", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.classifier = nil
		}, trace: []string{"credential-fence", "hba-fence", "connection", "cluster-admission", "cluster-drain"}},
		{name: "pre-role Schema55 audit", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				preRoleSchema55AuditErr = errors.New("audit refused")
		}, trace: []string{"credential-fence", "hba-fence", "connection", "cluster-admission", "cluster-drain", "classifier"}},
		{name: "role ACL", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				roleACLDependencies.executor = nil
		}, trace: []string{"credential-fence", "hba-fence", "connection", "cluster-admission", "cluster-drain", "classifier", "pre-role-schema55-audit"}},
		{name: "role ACL source error", mutate: func(chain *schema56PostgresAdminPlaneStopChainCandidate) {
			chain.stageSource.(*schema56PostgresAdminPlaneStopChainStageSourceFake).
				roleACLErr = errors.New("role ACL source refused")
		}, trace: []string{"credential-fence", "hba-fence", "connection", "cluster-admission", "cluster-drain", "classifier", "pre-role-schema55-audit"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var trace []string
			chain, selector := schema56PostgresAdminPlaneValidStopChain(t, func(stage string) {
				trace = append(trace, stage)
			})
			test.mutate(chain)
			candidate, err := newSchema56PostgresAdminPlaneSerializationCandidate(selector.generation)
			if err != nil {
				t.Fatal(err)
			}
			evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
			authority := &schema56PostgresExternalAdminPlaneAuthorityFake{with: func(
				ctx context.Context,
				_ schema56PostgresExternalAdminPlaneSelector,
				callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
			) error {
				return callback(ctx, evidence)
			}}
			if receipt, err := schema56PostgresExternalAdminPlaneTestChangeToStopped(t, candidate,
				context.Background(),
				selector,
				authority,
				chain,
			); !errors.Is(err, errSchema56PostgresExternalAdminPlaneLease) ||
				receipt != (schema56PostgresExternallyLeasedStoppedReceipt{}) {
				t.Fatalf("receipt/error = %#v/%v", receipt, err)
			}
			if !reflect.DeepEqual(trace, test.trace) {
				t.Fatalf("trace = %v, want %v", trace, test.trace)
			}
			schema56PostgresAdminPlaneWaitForPhase(t, candidate, schema56PostgresAdminPlaneStopped)
		})
	}
}

func TestSchema56PostgresAdminPlaneStopChainFailsClosedWhenPasswordNullAttestationIsRefused(t *testing.T) {
	t.Parallel()

	var trace []string
	chain, selector := schema56PostgresAdminPlaneValidStopChain(t, func(stage string) {
		trace = append(trace, stage)
	})
	root := chain.provider.root.(*schema56PostgresExternalAdminPlaneRootFake)
	root.passwordNull = func(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresRoleACLFenceReceipt,
	) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errors.New("password-null attestation refused")
	}

	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	if _, err := chain.run(
		context.Background(),
		lease,
		schema56PostgresExternalAdminPlaneValidCredentialHBAReceipt(t, selector, lease),
	); !errors.Is(err, errSchema56PostgresAdminPlaneStopChain) {
		t.Fatalf("password-null refusal error = %v", err)
	}
	wantTrace := []string{
		"connection", "cluster-admission", "cluster-drain", "classifier", "pre-role-schema55-audit", "role-acl",
	}
	if !reflect.DeepEqual(trace, wantTrace) {
		t.Fatalf("trace = %v, want %v", trace, wantTrace)
	}
}

func TestSchema56PostgresAdminPlaneRoleACLReceiptBindsExactClusterDrain(t *testing.T) {
	t.Parallel()

	input := schema56PostgresRoleACLFenceValidInput(t)
	input.ClusterBackendDrainSHA256 = [sha256.Size]byte{}
	if _, err := schema56PostgresRoleACLFenceCanonicalizeInput(input); !errors.Is(
		err,
		ErrSchema56PostgresRoleACLFencePreMutationRefused,
	) {
		t.Fatalf("zero cluster-drain digest error = %v", err)
	}

	stopped := schema56PostgresAdminPlaneValidStoppedEvidence(t)
	input = schema56PostgresRoleACLFenceValidInput(t)
	input.ConnectionFenceReceipt = stopped.connectionFence
	input.TargetDatabaseOID = stopped.connectionFence.targetDatabaseOID
	input.TargetDatabaseName = stopped.connectionFence.targetDatabaseName
	input.TargetDatabaseOwner = stopped.connectionFence.targetDatabaseOwner
	input.ClusterSystemIdentifier = stopped.connectionFence.clusterSystemIdentifier
	input.PreflightControlA = stopped.connectionFence.preflightControlA
	input.PreflightControlB = stopped.connectionFence.preflightControlB
	input.ClusterControl = stopped.connectionFence.clusterControlIdentity
	input.ClusterBackendDrainSHA256 = sha256.Sum256([]byte("different-valid-cluster-drain"))
	receipt, err := schema56PostgresRoleACLFenceApply(
		context.Background(),
		input,
		schema56PostgresRoleACLFenceValidExecutor(input, nil),
		schema56PostgresRoleACLFenceValidResolver(t, input, input.PreflightControlA, nil),
		schema56PostgresRoleACLFenceValidResolver(t, input, input.PreflightControlB, nil),
	)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.clusterBackendDrainSHA256 != input.ClusterBackendDrainSHA256 {
		t.Fatal("role/ACL receipt lost cluster-drain binding")
	}
	stopped.roleACLFence = receipt
	if err := schema56PostgresAdminPlaneValidateStoppedEvidence(stopped); !errors.Is(
		err,
		errSchema56PostgresAdminPlaneChangeUnresolved,
	) {
		t.Fatalf("spliced role/ACL receipt error = %v", err)
	}
}

func schema56PostgresAdminPlaneValidStopChain(
	t *testing.T,
	trace func(string),
) (*schema56PostgresAdminPlaneStopChainCandidate, schema56PostgresExternalAdminPlaneSelector) {
	t.Helper()
	connectionInput := schema56DatabaseConnectionFenceValidInput()
	connectionReceipt := schema56DatabaseConnectionFenceValidReceiptForTest(
		connectionInput,
		schema56DatabaseConnectionFenceExecutionReportedSuccess,
	)
	clusterInput := schema56PostgresClusterAdmissionFenceInput{
		TargetConnectionFenceReceipt: connectionReceipt,
	}
	clusterReceipt, err := schema56PostgresClusterAdmissionFenceApply(
		context.Background(),
		clusterInput,
		schema56PostgresClusterAdmissionFenceUnitExecutor(clusterInput, nil, nil),
		schema56PostgresClusterAdmissionFenceUnitResolver(
			clusterInput,
			connectionReceipt.preflightControlA,
			nil,
		),
		schema56PostgresClusterAdmissionFenceUnitResolver(
			clusterInput,
			connectionReceipt.clusterControlIdentity,
			nil,
		),
	)
	if err != nil {
		t.Fatalf("prepare cluster receipt: %v", err)
	}
	roleInput := schema56PostgresRoleACLFenceValidInput(t)
	hostAdmin, hostAdminSHA256 := schema56PostgresClusterBackendDrainHostAdminForTest(clusterReceipt, 5693)
	drainInput := schema56PostgresClusterBackendDrainInput{
		ClusterAdmissionFenceReceipt: clusterReceipt,
		OuterOperationLock:           roleInput.OuterOperationLock,
		MigrationDriver:              roleInput.MigrationDriver,
		HostAdminSession:             hostAdmin,
		HostAdminSessionSHA256:       hostAdminSHA256,
	}
	drainExecutor := schema56PostgresClusterBackendDrainTwoZeroExecutor(
		drainInput,
		schema56PostgresClusterBackendDrainTestTime(),
	)
	drainReceipt, err := schema56PostgresClusterBackendDrainApply(
		context.Background(),
		drainInput,
		drainExecutor,
	)
	if err != nil {
		t.Fatalf("prepare cluster drain receipt: %v", err)
	}
	roleInput.ConnectionFenceReceipt = connectionReceipt
	roleInput.ClusterBackendDrainSHA256 = drainReceipt.factsSHA256
	roleInput.TargetDatabaseOID = connectionReceipt.targetDatabaseOID
	roleInput.TargetDatabaseName = connectionReceipt.targetDatabaseName
	roleInput.TargetDatabaseOwner = connectionReceipt.targetDatabaseOwner
	roleInput.ClusterSystemIdentifier = connectionReceipt.clusterSystemIdentifier
	roleInput.PreflightControlA = connectionReceipt.preflightControlA
	roleInput.PreflightControlB = connectionReceipt.preflightControlB
	roleInput.ClusterControl = connectionReceipt.clusterControlIdentity
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.exactRosterSHA256 = schema56PostgresClusterAdmissionFenceRowsHash(clusterReceipt.finalRoster)
	selector.aclWriterSetSHA256 = schema56PostgresAdminPlaneAuthorityWriterSetSHA256(roleInput)
	controlIdentities, err := newPostgresControlSessionSet(
		roleInput.OuterOperationLock,
		roleInput.MigrationDriver,
		connectionReceipt.preflightControlA,
		connectionReceipt.preflightControlB,
		connectionReceipt.clusterControlIdentity,
	)
	if err != nil {
		t.Fatalf("control identities: %v", err)
	}
	selector.controlSessionsSHA256 = schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(
		controlIdentities.all(),
	)
	classifierExecutor := &schema56PostgresAdminPlaneAuthorityClassifierExecutorFake{
		observation: schema56PostgresAdminPlaneAuthorityValidObservation(roleInput),
	}
	classifier, err := newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(classifierExecutor)
	if err != nil {
		t.Fatalf("new classifier: %v", err)
	}
	classifierReceipt, err := classifier.classify(
		context.Background(),
		schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector),
		connectionReceipt,
		clusterReceipt,
		drainReceipt,
	)
	if err != nil {
		t.Fatalf("prepare classifier receipt: %v", err)
	}
	roleInput.ClassifierManifestSHA256 = classifierReceipt.policyManifestSHA256
	roleInput.ClassifierReceiptSHA256 = classifierReceipt.factsSHA256
	roleInput.ExpectedStoppedAuthorizationGraphRows = classifierReceipt.expectedStoppedAuthorizationGraphRows
	roleInput.ExpectedStoppedAuthorizationGraphSHA256 = classifierReceipt.expectedStoppedAuthorizationGraphSHA256

	connectionExecutor := schema56DatabaseConnectionFenceValidExecutor(connectionInput, nil)
	connectionExecute := connectionExecutor.execute
	connectionExecutor.execute = func(ctx context.Context, statement string) error {
		if trace != nil {
			trace("connection")
		}
		return connectionExecute(ctx, statement)
	}
	clusterExecutor := schema56PostgresClusterAdmissionFenceUnitExecutor(clusterInput, nil, nil)
	clusterExecute := clusterExecutor.execute
	clusterExecutor.execute = func(
		ctx context.Context,
		mutation schema56PostgresClusterAdmissionFenceAtomicMutation,
	) error {
		if trace != nil {
			trace("cluster-admission")
		}
		return clusterExecute(ctx, mutation)
	}
	actualDrainExecutor := schema56PostgresClusterBackendDrainTwoZeroExecutor(
		drainInput,
		schema56PostgresClusterBackendDrainTestTime(),
	)
	tracingDrain := &schema56PostgresAdminPlaneTracingClusterDrainExecutor{
		inner: actualDrainExecutor,
		trace: trace,
	}
	roleExecutor := schema56PostgresRoleACLFenceValidExecutor(roleInput, nil)
	roleExecute := roleExecutor.execute
	roleExecutor.execute = func(
		ctx context.Context,
		mutation schema56PostgresRoleACLFenceAtomicMutation,
	) error {
		if trace != nil {
			trace("role-acl")
		}
		return roleExecute(ctx, mutation)
	}
	controlA := schema56ControlPlaneTestOwnedSession(
		connectionReceipt.preflightControlA,
		roleInput.OuterOperationLock,
		nil,
	)
	controlA.connection = &sql.Conn{}
	controlPlane := &schema56PostgresControlPlane{
		identities:            controlIdentities,
		target:                roleInput.OuterOperationLock,
		expectedMigrationRole: roleInput.OuterOperationLock.SessionUser,
	}
	controlPlane.sessions[0] = controlA
	dependencies := schema56PostgresAdminPlaneStopChainDependencies{controlPlane: controlPlane}
	root := &schema56PostgresExternalAdminPlaneRootFake{
		with: func(ctx context.Context, got schema56PostgresExternalAdminPlaneSelector, callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error) error {
			if got != selector {
				return errSchema56PostgresExternalAdminPlaneLease
			}
			return callback(ctx, schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector))
		},
		credential: &schema56PostgresExternalAdminPlaneCredentialFencerFake{trace: trace},
		hba:        &schema56PostgresExternalAdminPlaneHBAFencerFake{trace: trace},
	}
	provider, err := newSchema56PostgresExternalAdminPlaneProviderCandidate(selector, root, dependencies)
	if err != nil {
		t.Fatalf("new provider: %v", err)
	}
	chain := provider.chain
	chain.stageSource = &schema56PostgresAdminPlaneStopChainStageSourceFake{
		trace: trace,
		connectionDependencies: schema56DatabaseConnectionFencePostgresDependenciesCandidate{
			input:     connectionInput,
			executor:  connectionExecutor,
			resolverA: schema56DatabaseConnectionFenceValidResolver(t, connectionInput, connectionInput.PreflightControlA, nil),
			resolverB: schema56DatabaseConnectionFenceValidResolver(t, connectionInput, connectionInput.PreflightControlB, nil),
		},
		clusterDependencies: schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{
			input:     clusterInput,
			executor:  clusterExecutor,
			resolverA: schema56PostgresClusterAdmissionFenceUnitResolver(clusterInput, connectionReceipt.preflightControlA, nil),
			resolverK: schema56PostgresClusterAdmissionFenceUnitResolver(clusterInput, connectionReceipt.clusterControlIdentity, nil),
		},
		clusterDrainDependencies: schema56PostgresClusterBackendDrainPostgresDependenciesCandidate{
			input:    drainInput,
			executor: tracingDrain,
		},
		roleACLDependencies: schema56PostgresRoleACLFencePostgresDependenciesCandidate{
			input:     roleInput,
			executor:  roleExecutor,
			resolverA: schema56PostgresRoleACLFenceValidResolver(t, roleInput, roleInput.PreflightControlA, nil),
			resolverB: schema56PostgresRoleACLFenceValidResolver(t, roleInput, roleInput.PreflightControlB, nil),
		},
	}
	pinned, ok := chain.classifier.executor.(*schema56PostgresAdminPlaneAuthorityPinnedExecutor)
	if !ok {
		t.Fatal("stop chain classifier is not bound to pinned C1 executor")
	}
	observation := schema56PostgresAdminPlaneAuthorityValidObservation(roleInput)
	queries := schema56PostgresAdminPlaneAuthorityQueries()
	var classifierTrace sync.Once
	transaction := &schema56PostgresAdminPlaneAuthorityFakeTransaction{
		identity:  connectionReceipt.preflightControlA,
		isolation: "repeatable read",
		readOnly:  true,
		rowsFactory: func(index int) *schema56PostgresAdminPlaneAuthorityFakeRows {
			classifierTrace.Do(func() {
				if trace != nil {
					trace("classifier")
				}
			})
			name := queries[index-1][0]
			var rows [][]any
			for _, raw := range observation.LiveRows {
				if raw[0] != name {
					continue
				}
				row := make([]any, len(raw)-1)
				for column := 1; column < len(raw); column++ {
					row[column-1] = raw[column]
				}
				rows = append(rows, row)
			}
			columns := []string{"column"}
			if len(rows) > 0 {
				columns = make([]string, len(rows[0]))
				for column := range columns {
					columns[column] = "column"
				}
			}
			return &schema56PostgresAdminPlaneAuthorityFakeRows{columns: columns, rows: rows}
		},
	}
	pinned.beginReadOnly = func(context.Context, *sql.Conn) (
		schema56PostgresAdminPlaneAuthorityReadTransaction,
		error,
	) {
		return transaction, nil
	}
	return chain, selector
}
