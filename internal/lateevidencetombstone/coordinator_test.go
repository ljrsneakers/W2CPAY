package lateevidencetombstone

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/token"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testBaseTime = time.Date(2026, 8, 4, 8, 0, 0, 0, time.UTC)

type repositoryStub struct {
	closeCalls           int
	lateCalls            int
	closeView            CloseCommandView
	lateView             LateEvidenceCommandView
	closeErr             error
	lateErr              error
	closeResultWithError bool
	lateResultWithError  bool
	closePanic           bool
	latePanic            bool
	panicValue           any
	cancel               context.CancelFunc
	closeMutate          func(*closeDatabaseResult)
	lateMutate           func(*lateEvidenceDatabaseResult)
}

func (stub *repositoryStub) CloseNoValidPayment(
	_ context.Context,
	view CloseCommandView,
) (closeDatabaseResult, error) {
	stub.closeCalls++
	stub.closeView = view
	if stub.closePanic {
		panic(stub.panicValue)
	}
	if stub.cancel != nil {
		stub.cancel()
	}
	if stub.closeErr != nil && !stub.closeResultWithError {
		return closeDatabaseResult{}, stub.closeErr
	}
	result := validCloseResult(view)
	if stub.closeMutate != nil {
		stub.closeMutate(&result)
	}
	return result, stub.closeErr
}

func (stub *repositoryStub) RecordLateEvidence(
	_ context.Context,
	view LateEvidenceCommandView,
) (lateEvidenceDatabaseResult, error) {
	stub.lateCalls++
	stub.lateView = view
	if stub.latePanic {
		panic(stub.panicValue)
	}
	if stub.cancel != nil {
		stub.cancel()
	}
	if stub.lateErr != nil && !stub.lateResultWithError {
		return lateEvidenceDatabaseResult{}, stub.lateErr
	}
	result := validLateResult(view)
	if stub.lateMutate != nil {
		stub.lateMutate(&result)
	}
	return result, stub.lateErr
}

func TestCloseAcceptsExactExpiredTombstoneProof(t *testing.T) {
	stub := &repositoryStub{}
	coordinator := mustCoordinator(t, stub)
	command := validCloseCommand(t)
	receipt, err := coordinator.closeNoValidPayment(context.Background(), command)
	if err != nil {
		t.Fatal(err)
	}
	if stub.closeCalls != 1 || receipt.CommandID != command.data.commandID ||
		receipt.Original.ResultStatus != InvoiceStatusExpired ||
		receipt.Current.Status != InvoiceStatusExpired ||
		receipt.Tombstone.ReopenAllowed || receipt.Tombstone.NextSettlementGeneration != 0 ||
		receipt.Tombstone.TupleReuseAllowed || receipt.Effects.ExpiredOutboxCount != 1 ||
		receipt.PaidEscape.DeliveryAttemptCount != 0 ||
		receipt.Epoch.Operation != EpochExclusiveAdvance ||
		receipt.Epoch.CommittedEpoch != receipt.Epoch.SingletonEpochAtLock+1 ||
		receipt.ResolutionMode != ResolutionAcknowledgedLedger ||
		!nonzeroDigest(receipt.CurrentReadback.ProofDigest) {
		t.Fatalf("unexpected close receipt: %+v", receipt)
	}
}

func TestPublicCommandsCannotSelectTargetScopeOrOperation(t *testing.T) {
	for _, value := range []any{
		CloseNoValidPaymentCommand{}, RecordLateEvidenceCommand{},
		CloseCommandView{}, LateEvidenceCommandView{}, coordinator{},
	} {
		typeOfValue := reflect.TypeOf(value)
		for index := range typeOfValue.NumField() {
			field := typeOfValue.Field(index)
			if field.PkgPath == "" {
				t.Fatalf("%s exposes caller-writable field %s", typeOfValue, field.Name)
			}
			name := strings.ToLower(field.Name)
			for _, forbidden := range []string{"target", "status", "scope", "asset", "address", "amount", "operation", "sql", "callback"} {
				if strings.Contains(name, forbidden) {
					t.Fatalf("%s carries caller-selected %s field %s", typeOfValue, forbidden, field.Name)
				}
			}
		}
	}
	repositoryType := reflect.TypeOf((*repository)(nil)).Elem()
	if repositoryType.NumMethod() != 2 {
		t.Fatalf("Repository is not two fixed ABIs: %v", repositoryType)
	}
	for _, methodName := range []string{"CloseNoValidPayment", "RecordLateEvidence"} {
		method, found := repositoryType.MethodByName(methodName)
		if !found || method.Type.NumOut() != 2 {
			t.Fatalf("missing narrow repository method %s", methodName)
		}
		resultType := method.Type.Out(0)
		if resultType.PkgPath() == "" || token.IsExported(resultType.Name()) ||
			!strings.HasSuffix(resultType.Name(), "DatabaseResult") {
			t.Fatalf("%s result is externally forgeable: %v", methodName, resultType)
		}
	}
}

func TestCloseRejectsEveryNonExpiredOrUnexpiredResult(t *testing.T) {
	tests := map[string]func(*closeDatabaseResult){
		"PENDING": func(result *closeDatabaseResult) {
			result.Original.ResultStatus = InvoiceStatus("PENDING")
		},
		"CANCELLED": func(result *closeDatabaseResult) {
			result.Original.ResultStatus = InvoiceStatus("CANCELLED")
		},
		"not yet expired": func(result *closeDatabaseResult) {
			result.Absence.DatabaseClockAtCheck = result.ExactTuple.MatchingUntil
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(result)
				sealCloseResult(result)
			})
		})
	}
}

func TestCloseRejectsOldEpochGateAndMissingActivityCAS(t *testing.T) {
	tests := map[string]func(*closeDatabaseResult){
		"stable gate from claim epoch": func(result *closeDatabaseResult) {
			result.Epoch.StableGateGeneration = result.Epoch.SingletonEpochAtLock
		},
		"money epoch observation changed after stable gate": func(result *closeDatabaseResult) {
			result.Epoch.MoneyEpochObservedAfterStableGate--
		},
		"singleton changed after gate": func(result *closeDatabaseResult) {
			result.Epoch.SingletonEpochAfterGate++
		},
		"activity not incremented": func(result *closeDatabaseResult) {
			result.Epoch.ActivityVersionAtCommit = result.Epoch.ActivityVersionAtPredicate
			result.Absence.ActivityVersionAtCommit = result.Epoch.ActivityVersionAtCommit
		},
		"epoch not advanced": func(result *closeDatabaseResult) {
			result.Epoch.CommittedEpoch = result.Epoch.SingletonEpochAtLock
			result.Tombstone.CommittedMoneyEpoch = result.Epoch.CommittedEpoch
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(result)
				sealCloseResult(result)
			})
		})
	}
}

func TestCloseRejectsIncompleteAbsenceAndPaidEscape(t *testing.T) {
	tests := map[string]func(*closeDatabaseResult){
		"absence wrong locked scope": func(result *closeDatabaseResult) {
			result.Absence.LockedScopeProofDigest = digest("wrong-locked-scope")
		},
		"partial payment":     func(result *closeDatabaseResult) { result.Absence.PartialPaymentCount = 1 },
		"provisional payment": func(result *closeDatabaseResult) { result.Absence.ProvisionalPaymentCount = 1 },
		"overpayment":         func(result *closeDatabaseResult) { result.Absence.OverpaidPaymentCount = 1 },
		"pending finality":    func(result *closeDatabaseResult) { result.Absence.PendingFinalityCount = 1 },
		"pre epoch lease":     func(result *closeDatabaseResult) { result.Absence.PreEpochLeaseCount = 1 },
		"materialized event":  func(result *closeDatabaseResult) { result.PaidEscape.PaidEventCount = 1 },
		"delivery":            func(result *closeDatabaseResult) { result.PaidEscape.DeliveryCount = 1 },
		"attempt":             func(result *closeDatabaseResult) { result.PaidEscape.DeliveryAttemptCount = 1 },
		"processing":          func(result *closeDatabaseResult) { result.PaidEscape.ProcessingCount = 1 },
		"published":           func(result *closeDatabaseResult) { result.PaidEscape.PublishedCount = 1 },
		"may escape":          func(result *closeDatabaseResult) { result.PaidEscape.MayHaveEscapedCount = 1 },
		"fulfillment":         func(result *closeDatabaseResult) { result.PaidEscape.FulfillmentHoldOrReleaseCount = 1 },
		"pending not killed":  func(result *closeDatabaseResult) { result.PaidEscape.PendingPaidOutboxMovedToDead = 0 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(result)
				sealCloseResult(result)
			})
		})
	}
}

func TestCloseRejectsWrongPaidAndClosureScopeBindings(t *testing.T) {
	tests := map[string]func(*closeDatabaseResult){
		"paid wrong invoice": func(result *closeDatabaseResult) {
			result.PaidEscape.InvoiceID = InvoiceID{value: uuid(99)}
		},
		"paid wrong generation": func(result *closeDatabaseResult) {
			result.PaidEscape.SettlementGeneration++
		},
		"paid wrong tuple": func(result *closeDatabaseResult) {
			result.PaidEscape.ExactTupleDigest = digest("wrong-tuple")
		},
		"paid underdeclared scope": func(result *closeDatabaseResult) {
			result.PaidEscape.CompleteScopeCount = 0
		},
		"closure wrong root": func(result *closeDatabaseResult) {
			result.Effects.BusinessRootID = BusinessRootID{value: uuid(99)}
		},
		"closure wrong command": func(result *closeDatabaseResult) {
			result.Effects.ResolutionCommandID = CommandID{value: uuid(99)}
		},
		"closure wrong event": func(result *closeDatabaseResult) {
			result.Effects.EventType = "payment.paid"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(result)
				sealCloseResult(result)
			})
		})
	}
}

func TestCloseRejectsSwappedEvidenceSnapshotsAfterFullReseal(t *testing.T) {
	other := validCloseResult(alternateCloseView())
	for name, mutate := range map[string]func(*closeDatabaseResult){
		"evidence only": func(result *closeDatabaseResult) {
			result.Evidence = other.Evidence
		},
		"evidence and paid snapshot": func(result *closeDatabaseResult) {
			result.Evidence = other.Evidence
			result.PaidEscape = other.PaidEscape
		},
		"forged mutually rebound payment snapshot": func(result *closeDatabaseResult) {
			result.Evidence.PaymentSideEffectSetDigest = digest("forged-payment-side-effects")
			result.PaidEscape.EvidenceSnapshotBindingDigest =
				evidenceSnapshotBindingDigest(result.Evidence)
			result.PaidEscape.ProofDigest = paidEscapeProofDigest(result.PaidEscape)
			result.Evidence.PaidEscapeProofDigest = result.PaidEscape.ProofDigest
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(result)
				sealCloseResult(result)
			})
		})
	}
}

func TestCloseRejectsRootDriftLockOrderAndCollision(t *testing.T) {
	tests := map[string]func(*LockedScopeProof){
		"root drift":             func(value *LockedScopeProof) { value.RootGenerationAtCommit++ },
		"caller scope":           func(value *LockedScopeProof) { value.CallerDeclaredScopeCount = 1 },
		"underdeclared scope":    func(value *LockedScopeProof) { value.UnderdeclaredScopeCount = 1 },
		"scope drift":            func(value *LockedScopeProof) { value.ScopeDriftCount = 1 },
		"cross-domain collision": func(value *LockedScopeProof) { value.CrossDomainCollisionCount = 1 },
		"noncanonical order":     func(value *LockedScopeProof) { value.CanonicalOrderVerified = false },
		"wrong asset set":        func(value *LockedScopeProof) { value.ChainAssetSetDigest = digest("wrong-assets") },
		"wrong tuple set":        func(value *LockedScopeProof) { value.ExactTupleSetDigest = digest("wrong-tuples") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(&result.LockedScope)
				sealCloseResult(result)
			})
		})
	}
}

func TestCloseRejectsOmittedOrCrossDomainRowsAfterFullReseal(t *testing.T) {
	for name, mutate := range map[string]func(*closeDatabaseResult){
		"omitted reservation row": func(result *closeDatabaseResult) {
			result.BusinessRows = removeBusinessRowsOfKind(
				result.BusinessRows, businessRowReservation,
			)
		},
		"root key reused by business row": func(result *closeDatabaseResult) {
			result.BusinessRows[0].RowID = RecordID{value: result.CommandRoot.id.value}
			result.BusinessRows[0].ProofDigest =
				businessRowProofDigest(result.BusinessRows[0])
			result.BusinessRows = sortBusinessRows(result.BusinessRows)
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(result)
				rebindCloseScopeAndSnapshotsFromCurrentRows(result)
				sealCloseResult(result)
			})
		})
	}
}

func TestSignedLockEvidenceDeduplicatesPhysicalRowsButRejectsCrossDomainKeys(t *testing.T) {
	view, err := closeCommandView(validCloseCommand(t))
	if err != nil {
		t.Fatal(err)
	}
	result := validCloseResult(view)
	root := RecordID{value: result.CommandRoot.id.value}
	references, consistent := canonicalSignedLockEvidence(
		root,
		[]ChainAssetID{result.ExactTuple.ChainAssetID, result.ExactTuple.ChainAssetID},
		[]ExactMatchTupleProof{result.ExactTuple, result.ExactTuple},
		result.BusinessRows,
	)
	if !consistent {
		t.Fatal("valid physical lock references were inconsistent")
	}
	collisionCount, _ := canonicalCollisionProof(references)
	if collisionCount != 0 || len(references) != 10 {
		t.Fatalf("reservation tuple/business reference was not deduplicated: refs=%d collisions=%d",
			len(references), collisionCount)
	}

	rows := append([]businessRowProof(nil), result.BusinessRows...)
	for index := range rows {
		if rows[index].Kind == businessRowInvoice {
			rows[index].RowID = root
			rows[index].ProofDigest = businessRowProofDigest(rows[index])
			break
		}
	}
	references, consistent = canonicalSignedLockEvidence(
		root,
		[]ChainAssetID{result.ExactTuple.ChainAssetID},
		[]ExactMatchTupleProof{result.ExactTuple},
		rows,
	)
	if !consistent {
		t.Fatal("cross-domain identities were incorrectly treated as one physical row")
	}
	collisionCount, _ = canonicalCollisionProof(references)
	if collisionCount == 0 {
		t.Fatal("different lock domains mapped to one signed key without collision")
	}
}

func TestCloseRejectsReopenGenerationReuseAndMutableRows(t *testing.T) {
	tests := map[string]func(*closeDatabaseResult){
		"reopen":                   func(result *closeDatabaseResult) { result.Tombstone.ReopenAllowed = true },
		"next generation":          func(result *closeDatabaseResult) { result.Tombstone.NextSettlementGeneration = 42 },
		"tuple reuse":              func(result *closeDatabaseResult) { result.Tombstone.TupleReuseAllowed = true },
		"replacement invoice":      func(result *closeDatabaseResult) { result.Tombstone.ReplacementInvoiceCount = 1 },
		"tombstone update allowed": func(result *closeDatabaseResult) { result.Immutability.UpdateDenied = false },
		"owner direct DML":         func(result *closeDatabaseResult) { result.Immutability.OwnerDirectDMLDenied = false },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(result)
				sealCloseResult(result)
			})
		})
	}
}

func TestCloseReplaySeparatesOriginalExpiredFromCurrentManualReview(t *testing.T) {
	stub := &repositoryStub{closeMutate: func(result *closeDatabaseResult) {
		immutableProof := result.Proof
		result.Current.Status = InvoiceStatusManualReview
		result.Current.InvoiceVersion = result.Original.InvoiceVersionAfter + 1
		result.Current.ObservedAt = result.Original.ResolvedAt.Add(time.Minute)
		refreshCloseCurrentReadback(result)
		if result.Proof != immutableProof {
			t.Fatal("dynamic Current re-sealed the immutable close ledger proof")
		}
	}}
	receipt, err := mustCoordinator(t, stub).closeNoValidPayment(
		context.Background(),
		validCloseCommand(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Original.ResultStatus != InvoiceStatusExpired ||
		receipt.Current.Status != InvoiceStatusManualReview ||
		receipt.Current.InvoiceVersion <= receipt.Original.InvoiceVersionAfter {
		t.Fatalf("stale original result was presented as current: %+v", receipt)
	}
}

func TestLateReplayAdvancesCurrentWithoutResealingImmutableLedger(t *testing.T) {
	stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
		immutableProof := result.Proof
		current := &result.Dispositions[0].Current
		current.InvoiceVersion++
		current.ObservedAt = result.Proof.ResolvedAt.Add(2 * time.Minute)
		refreshLateCurrentReadbacks(result)
		if result.Proof != immutableProof {
			t.Fatal("dynamic Current re-sealed the immutable late-evidence ledger proof")
		}
	}}
	receipt, err := mustCoordinator(t, stub).recordLateEvidence(
		context.Background(), validLateCommand(t),
	)
	if err != nil {
		t.Fatal(err)
	}
	current := receipt.Dispositions[0].Current
	if current.Status != InvoiceStatusManualReview ||
		!current.ObservedAt.After(receipt.ResolvedAt) {
		t.Fatalf("later current-state readback was rejected or stale: %+v", current)
	}
}

func TestLateInvoiceTransitionSupportsFirstAndSubsequentDistinctEvidence(t *testing.T) {
	t.Run("first late evidence transitions expired to manual review", func(t *testing.T) {
		receipt, err := mustCoordinator(t, &repositoryStub{}).recordLateEvidence(
			context.Background(), validLateCommand(t),
		)
		if err != nil {
			t.Fatal(err)
		}
		value := receipt.Dispositions[0]
		if value.InvoiceTransition.VersionAtLock != value.Original.InvoiceVersionAfter ||
			value.InvoiceTransition.VersionAfterEffect != value.Original.InvoiceVersionAfter+1 ||
			value.InvoiceTransition.PriorStatus != InvoiceStatusExpired ||
			value.InvoiceTransition.ResultStatus != InvoiceStatusManualReview ||
			value.Current.InvoiceVersion < value.InvoiceTransition.VersionAfterEffect {
			t.Fatalf("invalid first late transition: %+v", value.InvoiceTransition)
		}
	})

	t.Run("subsequent distinct evidence advances existing manual review", func(t *testing.T) {
		stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
			value := &result.Dispositions[0]
			value.InvoiceTransition.VersionAtLock = value.Original.InvoiceVersionAfter + 1
			value.InvoiceTransition.VersionAfterEffect = value.Original.InvoiceVersionAfter + 2
			value.InvoiceTransition.PriorStatus = InvoiceStatusManualReview
			value.Current.InvoiceVersion = value.InvoiceTransition.VersionAfterEffect
			value.ManualReview.ReviewCaseVersionBefore = 2
			value.ManualReview.ReviewCaseVersion = 3
			bindLateScopeAndSelection(result)
			invoiceRowFound := false
			for _, row := range result.BusinessRows {
				if row.Kind == businessRowInvoice &&
					row.RowID.value == value.Original.InvoiceID.value {
					invoiceRowFound = true
					if row.Generation != value.InvoiceTransition.VersionAtLock {
						t.Fatalf("invoice lock reference used post-effect version: %+v", row)
					}
				}
			}
			if !invoiceRowFound {
				t.Fatal("late invoice lock reference missing")
			}
			sealLateResult(result)
		}}
		receipt, err := mustCoordinator(t, stub).recordLateEvidence(
			context.Background(), validLateCommand(t),
		)
		if err != nil {
			t.Fatal(err)
		}
		value := receipt.Dispositions[0]
		if value.InvoiceTransition.PriorStatus != InvoiceStatusManualReview ||
			value.InvoiceTransition.VersionAtLock != value.Original.InvoiceVersionAfter+1 ||
			value.InvoiceTransition.VersionAfterEffect != value.Original.InvoiceVersionAfter+2 {
			t.Fatalf("invalid subsequent late transition: %+v", value.InvoiceTransition)
		}
	})
}

func TestLateInvoiceTransitionRejectsForgedOrImpossibleTransitionAfterFullReseal(t *testing.T) {
	tests := map[string]func(*lateEvidenceDatabaseResult){
		"version overflow": func(result *lateEvidenceDatabaseResult) {
			value := &result.Dispositions[0].InvoiceTransition
			value.VersionAtLock = ^uint64(0)
			value.VersionAfterEffect = 0
			value.PriorStatus = InvoiceStatusManualReview
		},
		"version gap": func(result *lateEvidenceDatabaseResult) {
			value := &result.Dispositions[0].InvoiceTransition
			value.VersionAfterEffect = value.VersionAtLock + 2
		},
		"version at lock predates original": func(result *lateEvidenceDatabaseResult) {
			value := &result.Dispositions[0].InvoiceTransition
			value.VersionAtLock = result.Dispositions[0].Original.InvoiceVersionAfter - 1
			value.VersionAfterEffect = value.VersionAtLock + 1
			value.PriorStatus = InvoiceStatusExpired
		},
		"first transition claims manual prior": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].InvoiceTransition.PriorStatus = InvoiceStatusManualReview
		},
		"subsequent transition claims expired prior": func(result *lateEvidenceDatabaseResult) {
			value := &result.Dispositions[0].InvoiceTransition
			value.VersionAtLock = result.Dispositions[0].Original.InvoiceVersionAfter + 1
			value.VersionAfterEffect = value.VersionAtLock + 1
			value.PriorStatus = InvoiceStatusExpired
		},
		"lock predates command transaction": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].InvoiceTransition.LockedAt =
				result.Proof.ExecutedOn.TransactionStartedAt.Add(-time.Microsecond)
		},
		"effect follows ledger record": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].InvoiceTransition.EffectAppliedAt =
				result.Proof.LedgerRecordedAt.Add(time.Microsecond)
		},
		"disposition predates transition effect": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Disposition.CreatedAt =
				result.Dispositions[0].InvoiceTransition.EffectAppliedAt.Add(-time.Microsecond)
		},
		"transition bound to other command": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].InvoiceTransition.CommandID = CommandID{value: uuid(99)}
		},
		"current version behind transition": func(result *lateEvidenceDatabaseResult) {
			value := &result.Dispositions[0]
			value.InvoiceTransition.VersionAtLock = value.Original.InvoiceVersionAfter + 1
			value.InvoiceTransition.VersionAfterEffect = value.Original.InvoiceVersionAfter + 2
			value.InvoiceTransition.PriorStatus = InvoiceStatusManualReview
			value.Current.InvoiceVersion = value.Original.InvoiceVersionAfter + 1
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
				mutate(result)
				bindLateScopeAndSelection(result)
				sealLateResult(result)
			}}
			_, err := mustCoordinator(t, stub).recordLateEvidence(
				context.Background(), validLateCommand(t),
			)
			if !errors.Is(err, errInvalidDatabaseProof) {
				t.Fatalf("fully re-sealed invalid late transition was accepted: %v", err)
			}
		})
	}
}

func TestCurrentReadbackAcceptsLeaseRenewalWithoutLedgerReseal(t *testing.T) {
	stub := &repositoryStub{closeMutate: func(result *closeDatabaseResult) {
		immutableProof := result.Proof
		readback := &result.CurrentReadback
		readback.ObservedOn.ExternalPrimaryEpoch++
		readback.ObservedOn.PrimaryLeaseDigest = digest("renewed-current-readback-lease")
		readback.LeaseValidUntil = result.Proof.Durability.LeaseValidUntil.Add(time.Minute)
		readback.ExternalAttestationDigest = digest("renewed-current-readback-attestation")
		sealCurrentStateReadbackProof(readback)
		if result.Proof != immutableProof {
			t.Fatal("lease renewal re-sealed immutable ledger")
		}
	}}
	if _, err := mustCoordinator(t, stub).closeNoValidPayment(
		context.Background(), validCloseCommand(t),
	); err != nil {
		t.Fatalf("authoritative lease renewal was rejected: %v", err)
	}
}

func TestCurrentReadbackRejectsUnprovedLineageLeaseAndCachedState(t *testing.T) {
	tests := map[string]func(*closeDatabaseResult){
		"timeline changed without ancestry": func(result *closeDatabaseResult) {
			result.CurrentReadback.ObservedOn.TimelineID++
		},
		"primary epoch rollback": func(result *closeDatabaseResult) {
			result.CurrentReadback.ObservedOn.ExternalPrimaryEpoch--
		},
		"forward epoch reuses immutable lease digest": func(result *closeDatabaseResult) {
			result.CurrentReadback.ObservedOn.ExternalPrimaryEpoch++
		},
		"immutable lease digest extends its own window": func(result *closeDatabaseResult) {
			result.CurrentReadback.LeaseValidUntil =
				result.Proof.Durability.LeaseValidUntil.Add(time.Minute)
		},
		"expired lease": func(result *closeDatabaseResult) {
			result.CurrentReadback.LeaseValidUntil =
				result.CurrentReadback.ReadbackAt.Add(-time.Microsecond)
		},
		"lease end equals readback": func(result *closeDatabaseResult) {
			result.CurrentReadback.LeaseValidUntil = result.CurrentReadback.ReadbackAt
		},
		"lease owner changed": func(result *closeDatabaseResult) {
			result.CurrentReadback.PrimaryLeaseOwnerDigest = digest("different-lease-owner")
		},
		"fencing authority changed": func(result *closeDatabaseResult) {
			result.CurrentReadback.FencingAuthorityDigest = digest("different-fencing-authority")
		},
		"fencing key rolled back": func(result *closeDatabaseResult) {
			result.CurrentReadback.FencingAuthorityKeyVersion =
				result.Proof.Durability.FencingAuthorityKeyVersion - 1
		},
		"not authoritative writable primary": func(result *closeDatabaseResult) {
			result.CurrentReadback.AuthoritativeWritablePrimary = false
		},
		"cached state predates read transaction": func(result *closeDatabaseResult) {
			result.Current.ObservedAt =
				result.CurrentReadback.ObservedOn.TransactionStartedAt.Add(-time.Microsecond)
			result.Current.StateDigest = currentStateDigest(result.Current)
			result.CurrentReadback.CurrentStateDigest = result.Current.StateDigest
		},
		"wrong immutable result binding": func(result *closeDatabaseResult) {
			result.CurrentReadback.ImmutableResultDigest = digest("different-immutable-result")
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			stub := &repositoryStub{closeMutate: func(result *closeDatabaseResult) {
				mutate(result)
				sealCurrentStateReadbackProof(&result.CurrentReadback)
			}}
			_, err := mustCoordinator(t, stub).closeNoValidPayment(
				context.Background(), validCloseCommand(t),
			)
			if !errors.Is(err, errInvalidDatabaseProof) ||
				errors.Is(err, errCurrentReadbackUnavailable) {
				t.Fatalf("fully re-sealed invalid current readback was accepted/misclassified: %v", err)
			}
		})
	}

	t.Run("disconnected lease authority binding", func(t *testing.T) {
		stub := &repositoryStub{closeMutate: func(result *closeDatabaseResult) {
			result.CurrentReadback.LeaseAuthorityBindingDigest =
				digest("attacker-supplied-disconnected-lease-binding")
			result.CurrentReadback.ProofDigest =
				currentStateReadbackProofDigest(result.CurrentReadback)
		}}
		_, err := mustCoordinator(t, stub).closeNoValidPayment(
			context.Background(), validCloseCommand(t),
		)
		if !errors.Is(err, errInvalidDatabaseProof) {
			t.Fatalf("outer reseal accepted disconnected lease authority binding: %v", err)
		}
	})
}

func TestLateCurrentReadbackRejectsLeaseAndLineageAfterFullReseal(t *testing.T) {
	tests := map[string]func(*CurrentStateReadbackProof){
		"timeline changed without ancestry": func(value *CurrentStateReadbackProof) {
			value.ObservedOn.TimelineID++
		},
		"forward epoch reuses immutable lease digest": func(value *CurrentStateReadbackProof) {
			value.ObservedOn.ExternalPrimaryEpoch++
		},
		"lease end equals readback": func(value *CurrentStateReadbackProof) {
			value.LeaseValidUntil = value.ReadbackAt
		},
		"lease owner changed": func(value *CurrentStateReadbackProof) {
			value.PrimaryLeaseOwnerDigest = digest("different-late-readback-lease-owner")
		},
		"not authoritative writable primary": func(value *CurrentStateReadbackProof) {
			value.AuthoritativeWritablePrimary = false
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
				readback := &result.Dispositions[0].CurrentReadback
				mutate(readback)
				sealCurrentStateReadbackProof(readback)
			}}
			_, err := mustCoordinator(t, stub).recordLateEvidence(
				context.Background(), validLateCommand(t),
			)
			if !errors.Is(err, errInvalidDatabaseProof) ||
				errors.Is(err, errCurrentReadbackUnavailable) {
				t.Fatalf("fully re-sealed invalid late readback was accepted/misclassified: %v", err)
			}
		})
	}
}

func TestCommittedProofWinsPostCallCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stub := &repositoryStub{cancel: cancel}
	receipt, err := mustCoordinator(t, stub).closeNoValidPayment(ctx, validCloseCommand(t))
	if err != nil || receipt.Original.ResultStatus != InvoiceStatusExpired {
		t.Fatalf("committed proof did not win cancellation: receipt=%+v err=%v", receipt, err)
	}
}

func TestAmbiguousCommitRequiresImmutableWritableResolutionRecord(t *testing.T) {
	stub := &repositoryStub{closeMutate: func(result *closeDatabaseResult) {
		result.Proof.ResolutionMode = ResolutionAmbiguousLedger
		sealCloseResult(result)
	}}
	receipt, err := mustCoordinator(t, stub).closeNoValidPayment(
		context.Background(), validCloseCommand(t),
	)
	if err != nil || receipt.ResolutionMode != ResolutionAmbiguousLedger {
		t.Fatalf("exact ambiguous ledger resolution rejected: receipt=%+v err=%v", receipt, err)
	}

	for name, mutate := range map[string]func(*commandProof){
		"read-only resolver cannot create record": func(proof *commandProof) {
			proof.ResolvedOn.ReadOnly = true
		},
		"missing immutable record proof": func(proof *commandProof) {
			proof.ResolutionRecordImmutabilityDigest = [sha256.Size]byte{}
		},
		"ledger and resolution identity reused": func(proof *commandProof) {
			proof.ResolutionRecordID = proof.LedgerID
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				result.Proof.ResolutionMode = ResolutionAmbiguousLedger
				mutate(&result.Proof)
				sealCloseResult(result)
			})
		})
	}
}

func TestAbsentUnknownAndPanicNeverBlindReplay(t *testing.T) {
	for name, stub := range map[string]*repositoryStub{
		"absent":  {closeErr: errLedgerAbsent},
		"unknown": {closeErr: errLedgerUnknown},
		"panic":   {closePanic: true, panicValue: nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := mustCoordinator(t, stub).closeNoValidPayment(
				context.Background(), validCloseCommand(t),
			)
			if err == nil || stub.closeCalls != 1 {
				t.Fatalf("unknown outcome was replayed: calls=%d err=%v", stub.closeCalls, err)
			}
			if name == "panic" && !errors.Is(err, errCommitOutcomeUnknown) {
				t.Fatalf("panic was not classified unknown: %v", err)
			}
		})
	}
}

func TestCurrentReadbackUnavailableFailsClosedWithoutLedgerReplay(t *testing.T) {
	t.Run("close", func(t *testing.T) {
		stub := &repositoryStub{closeMutate: func(result *closeDatabaseResult) {
			result.CurrentReadback = CurrentStateReadbackProof{}
		}}
		_, err := mustCoordinator(t, stub).closeNoValidPayment(
			context.Background(), validCloseCommand(t),
		)
		if !errors.Is(err, errCurrentReadbackUnavailable) ||
			errors.Is(err, errLedgerAbsent) || errors.Is(err, errLedgerUnknown) ||
			stub.closeCalls != 1 || !IsContractError(err) {
			t.Fatalf("missing close readback was misclassified or replayed: calls=%d err=%v",
				stub.closeCalls, err)
		}
	})

	t.Run("late", func(t *testing.T) {
		stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].CurrentReadback = CurrentStateReadbackProof{}
		}}
		_, err := mustCoordinator(t, stub).recordLateEvidence(
			context.Background(), validLateCommand(t),
		)
		if !errors.Is(err, errCurrentReadbackUnavailable) ||
			errors.Is(err, errLedgerAbsent) || errors.Is(err, errLedgerUnknown) ||
			stub.lateCalls != 1 || !IsContractError(err) {
			t.Fatalf("missing late readback was misclassified or replayed: calls=%d err=%v",
				stub.lateCalls, err)
		}
	})

	t.Run("invalid ledger is not reclassified as readback unavailable", func(t *testing.T) {
		stub := &repositoryStub{closeMutate: func(result *closeDatabaseResult) {
			result.Proof.ResultDigest = digest("corrupt-immutable-ledger-result")
			result.CurrentReadback = CurrentStateReadbackProof{}
		}}
		_, err := mustCoordinator(t, stub).closeNoValidPayment(
			context.Background(), validCloseCommand(t),
		)
		if !errors.Is(err, errInvalidDatabaseProof) ||
			errors.Is(err, errCurrentReadbackUnavailable) || stub.closeCalls != 1 {
			t.Fatalf("invalid ledger was hidden by missing readback: calls=%d err=%v",
				stub.closeCalls, err)
		}
	})

	for _, test := range []struct {
		name             string
		late             bool
		invalidateLedger bool
	}{
		{name: "repository close readback error after valid immutable ledger"},
		{name: "repository close readback error cannot hide invalid ledger", invalidateLedger: true},
		{name: "repository late readback error after valid immutable ledger", late: true},
		{name: "repository late readback error cannot hide invalid ledger", late: true, invalidateLedger: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			stub := &repositoryStub{
				closeErr: errCurrentReadbackUnavailable, lateErr: errCurrentReadbackUnavailable,
				closeResultWithError: true, lateResultWithError: true,
			}
			if test.invalidateLedger {
				stub.closeMutate = func(result *closeDatabaseResult) {
					result.Proof.ResultDigest = digest("invalid-close-immutable-result")
				}
				stub.lateMutate = func(result *lateEvidenceDatabaseResult) {
					result.Proof.ResultDigest = digest("invalid-late-immutable-result")
				}
			}

			var err error
			if test.late {
				_, err = mustCoordinator(t, stub).recordLateEvidence(
					context.Background(), validLateCommand(t),
				)
				if stub.lateCalls != 1 {
					t.Fatalf("late readback error replayed command: calls=%d", stub.lateCalls)
				}
			} else {
				_, err = mustCoordinator(t, stub).closeNoValidPayment(
					context.Background(), validCloseCommand(t),
				)
				if stub.closeCalls != 1 {
					t.Fatalf("close readback error replayed command: calls=%d", stub.closeCalls)
				}
			}
			if test.invalidateLedger {
				if !errors.Is(err, errInvalidDatabaseProof) ||
					errors.Is(err, errCurrentReadbackUnavailable) {
					t.Fatalf("invalid immutable ledger lost error priority: %v", err)
				}
			} else if !errors.Is(err, errCurrentReadbackUnavailable) ||
				errors.Is(err, errLedgerAbsent) || errors.Is(err, errLedgerUnknown) {
				t.Fatalf("repository readback error was misclassified: %v", err)
			}
		})
	}

	for _, late := range []bool{false, true} {
		name := "close"
		if late {
			name = "late"
		}
		t.Run("joined "+name+" readback and ledger error is not downgraded", func(t *testing.T) {
			joined := errors.Join(errCurrentReadbackUnavailable, errLedgerUnknown)
			stub := &repositoryStub{
				closeErr: joined, lateErr: joined,
				closeResultWithError: true, lateResultWithError: true,
			}
			var err error
			if late {
				_, err = mustCoordinator(t, stub).recordLateEvidence(
					context.Background(), validLateCommand(t),
				)
				if stub.lateCalls != 1 {
					t.Fatalf("joined late error replayed command: calls=%d", stub.lateCalls)
				}
			} else {
				_, err = mustCoordinator(t, stub).closeNoValidPayment(
					context.Background(), validCloseCommand(t),
				)
				if stub.closeCalls != 1 {
					t.Fatalf("joined close error replayed command: calls=%d", stub.closeCalls)
				}
			}
			if err == errCurrentReadbackUnavailable ||
				!errors.Is(err, errCurrentReadbackUnavailable) ||
				!errors.Is(err, errLedgerUnknown) {
				t.Fatalf("joined repository error was downgraded: %v", err)
			}
		})
	}
}

func TestStaleEpochRetryMustBeWholeCommandAndZeroEffect(t *testing.T) {
	stub := &repositoryStub{closeMutate: func(result *closeDatabaseResult) {
		result.Proof.AttemptCount = 2
		result.Proof.RetrySQLStates[0] = SQLStateStaleEpoch
		result.Proof.StaleEpochRetryCount = 1
		sealCloseResult(result)
	}}
	if _, err := mustCoordinator(t, stub).closeNoValidPayment(context.Background(), validCloseCommand(t)); err != nil {
		t.Fatalf("valid whole-command stale retry rejected: %v", err)
	}

	for name, mutate := range map[string]func(*commandProof){
		"blocked effect": func(proof *commandProof) { proof.StaleBlockedEffectCount = 1 },
		"cursor advance": func(proof *commandProof) { proof.StaleCursorAdvanceCount = 1 },
		"old fail write": func(proof *commandProof) { proof.StaleFailWriteCount = 1 },
		"business 55000 retry": func(proof *commandProof) {
			proof.AttemptCount = 2
			proof.RetrySQLStates[0] = SQLStateBusinessInvariant
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				result.Proof.AttemptCount = 2
				result.Proof.RetrySQLStates[0] = SQLStateStaleEpoch
				result.Proof.StaleEpochRetryCount = 1
				mutate(&result.Proof)
				sealCloseResult(result)
			})
		})
	}
}

func TestLateExactPartialSplitAndOverpaidAlwaysManualReview(t *testing.T) {
	tests := []struct {
		name       string
		observed   string
		cumulative string
		components uint32
		relation   AmountRelation
		shape      PaymentShape
	}{
		{"exact", "100000000", "100000000", 1, AmountExact, PaymentSingle},
		{"partial", "25000000", "25000000", 1, AmountUnderpaid, PaymentSingle},
		{"split exact", "40000000", "100000000", 3, AmountExact, PaymentSplit},
		{"split partial", "30000000", "70000000", 2, AmountUnderpaid, PaymentSplit},
		{"overpaid", "125000000", "125000000", 1, AmountOverpaid, PaymentSingle},
		{"split overpaid", "75000000", "150000000", 2, AmountOverpaid, PaymentSplit},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
				amount := &result.Dispositions[0].Disposition.Amount
				amount.ObservedAtomicAmount = test.observed
				amount.CumulativeAtomicAmount = test.cumulative
				amount.ComponentCount = test.components
				amount.Relation = test.relation
				amount.Shape = test.shape
				sealLateResult(result)
			}}
			receipt, err := mustCoordinator(t, stub).recordLateEvidence(
				context.Background(), validLateCommand(t),
			)
			if err != nil {
				t.Fatal(err)
			}
			disposition := receipt.Dispositions[0]
			if disposition.Current.Status != InvoiceStatusManualReview ||
				!nonzeroDigest(disposition.CurrentReadback.ProofDigest) ||
				disposition.Disposition.Classification != ClassificationLateTombstoned ||
				disposition.ForbiddenEffects != (ForbiddenSettlementEffects{
					ForbiddenSetDigest: disposition.ForbiddenEffects.ForbiddenSetDigest,
				}) {
				t.Fatalf("late amount escaped safe route: %+v", disposition)
			}
		})
	}
}

func TestLateAmbiguityBindsCompleteCandidateSet(t *testing.T) {
	stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
		first := result.Dispositions[0]
		second := cloneDispositionForInvoice(first, 70)
		result.Dispositions = []LateDispositionResult{first, second}
		for index := range result.Dispositions {
			value := &result.Dispositions[index].Disposition
			value.Classification = ClassificationAmbiguousCutover
			value.Ambiguity = AmbiguityAddressReuse | AmbiguityAmountReuse |
				AmbiguityWindowOverlap | AmbiguityMultipleInvoices
		}
		setLateCandidateSet(result)
		bindLateScopeAndSelection(result)
		sealLateResult(result)
	}}
	receipt, err := mustCoordinator(t, stub).recordLateEvidence(
		context.Background(), validLateCommandForCandidateCount(t, 2),
	)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.CandidateSetCount != 2 || len(receipt.Dispositions) != 2 {
		t.Fatalf("candidate set truncated: %+v", receipt)
	}
	for _, value := range receipt.Dispositions {
		if value.Disposition.Classification != ClassificationAmbiguousCutover ||
			value.Current.Status != InvoiceStatusManualReview ||
			value.ManualReview.ManualReviewOutboxCount != 1 ||
			value.ForbiddenEffects.PaidOutboxCount != 0 {
			t.Fatalf("ambiguous candidate was not contained: %+v", value)
		}
	}
}

func TestLateAllowsCanonicalSharedWalletAndReservationRows(t *testing.T) {
	sharedShape := func(result *lateEvidenceDatabaseResult) {
		first := &result.Dispositions[0]
		second := &result.Dispositions[1]
		second.ExactTuple = first.ExactTuple
	}
	stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
		configureAmbiguousPair(result, sharedShape)
		sealLateResult(result)
	}}
	receipt, err := mustCoordinator(t, stub).recordLateEvidence(
		context.Background(), validLateCommandForCandidateShape(t, 2, sharedShape),
	)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.CandidateSetCount != 2 || receipt.LockedScope.ExactTupleCount != 1 ||
		receipt.LockedScope.CrossDomainCollisionCount != 0 {
		t.Fatalf("shared wallet/reservation locks were not canonically deduplicated: %+v",
			receipt.LockedScope)
	}
}

func TestLateRejectsSharedReviewCaseAfterFullReseal(t *testing.T) {
	sharedCase := func(result *lateEvidenceDatabaseResult) {
		first := &result.Dispositions[0]
		second := &result.Dispositions[1]
		second.Tombstone.ReviewBusinessRootID = first.Tombstone.ReviewBusinessRootID
		second.Tombstone.ReviewCaseID = first.Tombstone.ReviewCaseID
		second.ManualReview.ReviewCaseID = first.ManualReview.ReviewCaseID
		second.ManualReview.ReviewCaseVersion = first.ManualReview.ReviewCaseVersion
	}
	stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
		configureAmbiguousPair(result, sharedCase)
		sealLateResult(result)
	}}
	_, err := mustCoordinator(t, stub).recordLateEvidence(
		context.Background(), validLateCommandForCandidateShape(t, 2, sharedCase),
	)
	if !errors.Is(err, errInvalidDatabaseProof) {
		t.Fatalf("shared review case escaped V1 fail-closed rule after full reseal: %v", err)
	}
}

func TestLateRejectsSharedPhysicalRowContentDrift(t *testing.T) {
	for name, shape := range map[string]func(*lateEvidenceDatabaseResult){
		"wallet generation drift": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[1].ExactTuple.WalletID =
				result.Dispositions[0].ExactTuple.WalletID
			result.Dispositions[1].ExactTuple.WalletVersion =
				result.Dispositions[0].ExactTuple.WalletVersion + 1
		},
		"reservation generation drift": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[1].ExactTuple.ReservationID =
				result.Dispositions[0].ExactTuple.ReservationID
			result.Dispositions[1].ExactTuple.ReservationVersion =
				result.Dispositions[0].ExactTuple.ReservationVersion + 1
		},
		"review case generation drift": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[1].Tombstone.ReviewBusinessRootID =
				result.Dispositions[0].Tombstone.ReviewBusinessRootID
			result.Dispositions[1].Tombstone.ReviewCaseID =
				result.Dispositions[0].Tombstone.ReviewCaseID
			result.Dispositions[1].ManualReview.ReviewCaseID =
				result.Dispositions[0].ManualReview.ReviewCaseID
			result.Dispositions[1].ManualReview.ReviewCaseVersion =
				result.Dispositions[0].ManualReview.ReviewCaseVersion + 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
				configureAmbiguousPair(result, shape)
				sealLateResult(result)
			}}
			_, err := mustCoordinator(t, stub).recordLateEvidence(
				context.Background(), validLateCommandForCandidateShape(t, 2, shape),
			)
			if !errors.Is(err, errInvalidDatabaseProof) {
				t.Fatalf("shared physical row drift was accepted: %v", err)
			}
		})
	}
}

func TestLateRejectsCandidateDeletionAgainstCommandCommitmentAfterFullReseal(t *testing.T) {
	stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
		first := result.Dispositions[0]
		second := cloneDispositionForInvoice(first, 70)
		result.Dispositions = []LateDispositionResult{first, second}
		for index := range result.Dispositions {
			result.Dispositions[index].Disposition.Classification =
				ClassificationAmbiguousCutover
			result.Dispositions[index].Disposition.Ambiguity = AmbiguityMultipleInvoices
		}
		setLateCandidateSet(result)
		bindLateScopeAndSelection(result)

		result.Dispositions = result.Dispositions[:1]
		setLateCandidateSet(result)
		bindLateScopeAndSelection(result)
		sealLateResult(result)
	}}
	_, err := mustCoordinator(t, stub).recordLateEvidence(
		context.Background(), validLateCommandForCandidateCount(t, 2),
	)
	if !errors.Is(err, errInvalidDatabaseProof) {
		t.Fatalf("candidate deletion escaped immutable command commitment: %v", err)
	}
}

func TestLateRejectsCurrentUnrelatedOrWashedProvenance(t *testing.T) {
	tests := map[string]func(*lateEvidenceDatabaseResult){
		"current eligible": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Disposition.Classification = ClassificationCurrentEligible
		},
		"current partial": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Disposition.Classification = ClassificationCurrentPartial
		},
		"current overpaid": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Disposition.Classification = ClassificationCurrentOverpaid
		},
		"unrelated": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Disposition.Classification = ClassificationUnrelated
		},
		"claim launders origin": func(result *lateEvidenceDatabaseResult) {
			provenance := &result.Dispositions[0].Disposition.Provenance
			provenance.EffectiveEvidenceEpoch = provenance.LatestClaimEpoch
		},
		"original epoch from future": func(result *lateEvidenceDatabaseResult) {
			provenance := &result.Dispositions[0].Disposition.Provenance
			provenance.OriginalProvenanceEpoch = provenance.LatestClaimEpoch + 1
		},
		"earliest epoch from future": func(result *lateEvidenceDatabaseResult) {
			provenance := &result.Dispositions[0].Disposition.Provenance
			provenance.EarliestObservedEpoch = provenance.LatestClaimEpoch + 1
		},
		"processing time chooses generation": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Disposition.DatabaseDerivedCandidate = false
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
				mutate(result)
				sealLateResult(result)
			})
		})
	}
}

func TestLateRejectsIncompleteCandidatePredicate(t *testing.T) {
	tests := map[string]func(*lateEvidenceDatabaseResult){
		"missing candidate": func(result *lateEvidenceDatabaseResult) {
			result.CandidateSelection.MissingCandidateCount = 1
		},
		"underdeclared candidate": func(result *lateEvidenceDatabaseResult) {
			result.CandidateSelection.UnderdeclaredCandidateCount = 1
		},
		"limit one": func(result *lateEvidenceDatabaseResult) {
			result.CandidateSelection.LimitOneApplied = true
		},
		"processing-time choice": func(result *lateEvidenceDatabaseResult) {
			result.CandidateSelection.ProcessingTimeSelection = true
		},
		"wrong locked scope": func(result *lateEvidenceDatabaseResult) {
			result.CandidateSelection.LockedScopeProofDigest = digest("wrong-scope")
		},
		"different disposition rule": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Disposition.CandidateSelectionRuleDigest = digest("different-rule")
		},
		"noncanonical common rule": func(result *lateEvidenceDatabaseResult) {
			forged := digest("attacker-resealed-selection-rule")
			result.CandidateSelection.CandidateSelectionRuleDigest = forged
			result.Dispositions[0].Disposition.CandidateSelectionRuleDigest = forged
			result.CandidateSelection.PostLockRereadDigest = digest("attacker-reread")
		},
		"forged post-lock reread": func(result *lateEvidenceDatabaseResult) {
			result.CandidateSelection.PostLockRereadDigest = digest("forged-reread")
		},
		"late scope drift": func(result *lateEvidenceDatabaseResult) {
			result.LockedScope.ScopeDriftCount = 1
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
				mutate(result)
				sealLateResult(result)
			})
		})
	}
}

func TestLateRejectsOmittedOrCrossDomainRowsAfterFullReseal(t *testing.T) {
	for name, mutate := range map[string]func(*lateEvidenceDatabaseResult){
		"omitted reservation row": func(result *lateEvidenceDatabaseResult) {
			result.BusinessRows = removeBusinessRowsOfKind(
				result.BusinessRows, businessRowReservation,
			)
		},
		"omitted review case row": func(result *lateEvidenceDatabaseResult) {
			result.BusinessRows = removeBusinessRowsOfKind(
				result.BusinessRows, businessRowReviewCase,
			)
		},
		"evidence root key reused by business row": func(result *lateEvidenceDatabaseResult) {
			result.BusinessRows[0].RowID = RecordID{value: result.EvidenceRoot.id.value}
			result.BusinessRows[0].ProofDigest =
				businessRowProofDigest(result.BusinessRows[0])
			result.BusinessRows = sortBusinessRows(result.BusinessRows)
		},
		"zero generation outside created review-case insert intent": func(result *lateEvidenceDatabaseResult) {
			for index := range result.BusinessRows {
				if result.BusinessRows[index].Kind != businessRowReviewCase {
					result.BusinessRows[index].Generation = 0
					result.BusinessRows[index].ProofDigest =
						businessRowProofDigest(result.BusinessRows[index])
					break
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
				mutate(result)
				rebindLateScopeAndSelectionFromCurrentRows(result)
				sealLateResult(result)
			})
		})
	}
}

func TestLateRejectsHistoricalTombstoneCaseOrTimeDriftAfterFullReseal(t *testing.T) {
	for name, mutate := range map[string]func(*lateEvidenceDatabaseResult){
		"case differs from business root": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Tombstone.ReviewCaseID = RecordID{value: uuid(99)}
			result.Dispositions[0].ManualReview.ReviewCaseID = RecordID{value: uuid(99)}
		},
		"tombstone predates original resolution": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].Tombstone.CreatedAt =
				result.Dispositions[0].Original.ResolvedAt.Add(-time.Microsecond)
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
				mutate(result)
				bindLateScopeAndSelection(result)
				sealLateResult(result)
			})
		})
	}
}

func TestTRONAddressRequiresBase58CheckMainnetPayload(t *testing.T) {
	valid := "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE"
	if !validTRONAddress(valid) || !validTRONAddress(OfficialTRONUSDTContract) {
		t.Fatal("known TRON mainnet Base58Check address rejected")
	}
	if validTRONAddress(valid[:len(valid)-1] + "F") {
		t.Fatal("same-length Base58 address with invalid checksum accepted")
	}
	if validTRONAddress("TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLS0") {
		t.Fatal("non-Base58 character accepted")
	}
}

func TestLateRejectsEverySettlementOrPaidEffect(t *testing.T) {
	fields := []struct {
		name   string
		mutate func(*ForbiddenSettlementEffects)
	}{
		{"provisional allocation", func(v *ForbiddenSettlementEffects) { v.ProvisionalAllocationCount = 1 }},
		{"confirmed allocation", func(v *ForbiddenSettlementEffects) { v.ConfirmedAllocationCount = 1 }},
		{"partial event", func(v *ForbiddenSettlementEffects) { v.PartialOutboxCount = 1 }},
		{"overpaid event", func(v *ForbiddenSettlementEffects) { v.OverpaidOutboxCount = 1 }},
		{"detected event", func(v *ForbiddenSettlementEffects) { v.DetectedOutboxCount = 1 }},
		{"confirming event", func(v *ForbiddenSettlementEffects) { v.ConfirmingOutboxCount = 1 }},
		{"paid event", func(v *ForbiddenSettlementEffects) { v.PaidOutboxCount = 1 }},
		{"fulfillment", func(v *ForbiddenSettlementEffects) { v.FulfillmentEffectCount = 1 }},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
				field.mutate(&result.Dispositions[0].ForbiddenEffects)
				sealLateResult(result)
			})
		})
	}
}

func TestLateRejectsIncompleteOrUnorderedCandidates(t *testing.T) {
	assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
		result.CandidateSetCount = 2
		result.Dispositions[0].Disposition.CandidateSetCount = 2
		sealLateResult(result)
	})
	assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
		first := result.Dispositions[0]
		second := cloneDispositionForInvoice(first, 70)
		result.Dispositions = []LateDispositionResult{first, second}
		setLateCandidateSet(result)
		bindLateScopeAndSelection(result)
		sealLateResult(result)
	})
	assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
		first := result.Dispositions[0]
		second := cloneDispositionForInvoice(first, 70)
		result.Dispositions = []LateDispositionResult{second, first}
		for index := range result.Dispositions {
			value := &result.Dispositions[index].Disposition
			value.Classification = ClassificationAmbiguousCutover
			value.Ambiguity = AmbiguityMultipleInvoices
		}
		setLateCandidateSet(result)
		bindLateScopeAndSelection(result)
		sealLateResult(result)
	})
}

func TestLateManualEffectsAreDispositionBoundAndUnique(t *testing.T) {
	for name, mutate := range map[string]func(*lateEvidenceDatabaseResult){
		"wrong invoice": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].ManualReview.InvoiceID = InvoiceID{value: uuid(99)}
		},
		"wrong transaction": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].ManualReview.TransactionID = BlockchainTransactionID{value: uuid(99)}
		},
		"wrong disposition": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].ManualReview.DispositionID = DispositionID{value: uuid(99)}
		},
		"wrong candidate set": func(result *lateEvidenceDatabaseResult) {
			result.Dispositions[0].ManualReview.CandidateSetDigest = digest("unrelated-candidates")
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
				mutate(result)
				sealLateResult(result)
			})
		})
	}
	assertLateProofRejected(t, func(result *lateEvidenceDatabaseResult) {
		first := result.Dispositions[0]
		second := cloneDispositionForInvoice(first, 70)
		second.ManualReview.FindingID = first.ManualReview.FindingID
		result.Dispositions = []LateDispositionResult{first, second}
		for index := range result.Dispositions {
			result.Dispositions[index].Disposition.Classification = ClassificationAmbiguousCutover
			result.Dispositions[index].Disposition.Ambiguity = AmbiguityMultipleInvoices
		}
		setLateCandidateSet(result)
		bindLateScopeAndSelection(result)
		sealLateResult(result)
	})
}

func TestLateManualReviewCaseModesBindTombstoneAndVersion(t *testing.T) {
	t.Run("created version one", func(t *testing.T) {
		insertIntentObserved := false
		stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
			manual := &result.Dispositions[0].ManualReview
			manual.CaseMode = CaseCreated
			manual.ReviewCaseVersionBefore = 0
			manual.ReviewCaseVersion = 1
			bindLateScopeAndSelection(result)
			for _, row := range result.BusinessRows {
				if row.Kind == businessRowReviewCase && row.RowID == manual.ReviewCaseID {
					insertIntentObserved = row.Generation == 0
				}
			}
			sealLateResult(result)
		}}
		receipt, err := mustCoordinator(t, stub).recordLateEvidence(
			context.Background(), validLateCommand(t),
		)
		if err != nil || !insertIntentObserved ||
			receipt.Dispositions[0].ManualReview.CaseMode != CaseCreated ||
			receipt.Dispositions[0].ManualReview.ReviewCaseVersion != 1 {
			t.Fatalf("valid initial review case was rejected: receipt=%+v err=%v", receipt, err)
		}
	})

	t.Run("appended version greater than one", func(t *testing.T) {
		beforeVersionLockObserved := false
		stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
			manual := result.Dispositions[0].ManualReview
			for _, row := range result.BusinessRows {
				if row.Kind == businessRowReviewCase && row.RowID == manual.ReviewCaseID {
					beforeVersionLockObserved = row.Generation == manual.ReviewCaseVersionBefore
				}
			}
		}}
		receipt, err := mustCoordinator(t, stub).recordLateEvidence(
			context.Background(), validLateCommand(t),
		)
		if err != nil || !beforeVersionLockObserved ||
			receipt.Dispositions[0].ManualReview.CaseMode != CaseAppended ||
			receipt.Dispositions[0].ManualReview.ReviewCaseVersion <= 1 {
			t.Fatalf("valid appended review case was rejected: receipt=%+v err=%v", receipt, err)
		}
	})

	for name, mutate := range map[string]func(*ManualReviewEffectSet){
		"created wrong tombstone case": func(value *ManualReviewEffectSet) {
			value.CaseMode = CaseCreated
			value.ReviewCaseVersionBefore = 0
			value.ReviewCaseVersion = 1
			value.ReviewCaseID = RecordID{value: uuid(99)}
		},
		"appended wrong tombstone case": func(value *ManualReviewEffectSet) {
			value.CaseMode = CaseAppended
			value.ReviewCaseVersionBefore = 1
			value.ReviewCaseVersion = 2
			value.ReviewCaseID = RecordID{value: uuid(99)}
		},
		"created noninitial version": func(value *ManualReviewEffectSet) {
			value.CaseMode = CaseCreated
			value.ReviewCaseVersionBefore = 0
			value.ReviewCaseVersion = 2
		},
		"created nonzero prior version": func(value *ManualReviewEffectSet) {
			value.CaseMode = CaseCreated
			value.ReviewCaseVersionBefore = 1
			value.ReviewCaseVersion = 2
		},
		"appended initial version": func(value *ManualReviewEffectSet) {
			value.CaseMode = CaseAppended
			value.ReviewCaseVersionBefore = 1
			value.ReviewCaseVersion = 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
				mutate(&result.Dispositions[0].ManualReview)
				bindLateScopeAndSelection(result)
				sealLateResult(result)
			}}
			_, err := mustCoordinator(t, stub).recordLateEvidence(
				context.Background(), validLateCommand(t),
			)
			if !errors.Is(err, errInvalidDatabaseProof) {
				t.Fatalf("fully re-sealed invalid case mode/version was accepted: %v", err)
			}
		})
	}

	t.Run("appended post-effect generation cannot replace CAS lock generation", func(t *testing.T) {
		stub := &repositoryStub{lateMutate: func(result *lateEvidenceDatabaseResult) {
			manual := result.Dispositions[0].ManualReview
			for index := range result.BusinessRows {
				row := &result.BusinessRows[index]
				if row.Kind == businessRowReviewCase && row.RowID == manual.ReviewCaseID {
					row.Generation = manual.ReviewCaseVersion
					row.ProofDigest = businessRowProofDigest(*row)
				}
			}
			rebindLateScopeAndSelectionFromCurrentRows(result)
			sealLateResult(result)
		}}
		_, err := mustCoordinator(t, stub).recordLateEvidence(
			context.Background(), validLateCommand(t),
		)
		if !errors.Is(err, errInvalidDatabaseProof) {
			t.Fatalf("fully re-sealed post-effect review-case lock generation was accepted: %v", err)
		}
	})
}

func TestDurabilityStructuralBindingRejectsDisconnectedFields(t *testing.T) {
	tests := map[string]func(*commandProof){
		"different cluster": func(proof *commandProof) {
			proof.Durability.ClusterIncarnationID = uuid(99)
		},
		"commit not applied": func(proof *commandProof) {
			proof.Durability.MinimumStandbyApplyLSN = proof.Durability.CommitWALLSN - 1
		},
		"quorum absent": func(proof *commandProof) {
			proof.Durability.ConfirmedStandbyCount = 0
		},
		"lease starts late": func(proof *commandProof) {
			proof.Durability.LeaseValidFrom = proof.ExecutedOn.TransactionStartedAt.Add(time.Microsecond)
		},
		"lease ends before resolver": func(proof *commandProof) {
			proof.Durability.LeaseValidUntil = proof.ResolvedAt.Add(-time.Microsecond)
		},
		"lease ends exactly at resolver": func(proof *commandProof) {
			proof.Durability.LeaseValidUntil = proof.ResolvedAt
		},
		"not write-boundary enforced": func(proof *commandProof) {
			proof.Durability.LeaseEnforcedAtWriteBoundary = false
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			assertCloseProofRejected(t, func(result *closeDatabaseResult) {
				mutate(&result.Proof)
				sealCloseResult(result)
			})
		})
	}
}

func assertCloseProofRejected(t *testing.T, mutate func(*closeDatabaseResult)) {
	t.Helper()
	stub := &repositoryStub{closeMutate: mutate}
	_, err := mustCoordinator(t, stub).closeNoValidPayment(context.Background(), validCloseCommand(t))
	if !errors.Is(err, errInvalidDatabaseProof) {
		t.Fatalf("unsafe close proof accepted: %v", err)
	}
}

func assertLateProofRejected(t *testing.T, mutate func(*lateEvidenceDatabaseResult)) {
	t.Helper()
	stub := &repositoryStub{lateMutate: mutate}
	_, err := mustCoordinator(t, stub).recordLateEvidence(context.Background(), validLateCommand(t))
	if !errors.Is(err, errInvalidDatabaseProof) {
		t.Fatalf("unsafe late-evidence proof accepted: %v", err)
	}
}

func mustCoordinator(t *testing.T, repository repository) *coordinator {
	t.Helper()
	coordinator, err := newCoordinator(repository)
	if err != nil {
		t.Fatal(err)
	}
	return coordinator
}

func validCloseCommand(t *testing.T) CloseNoValidPaymentCommand {
	t.Helper()
	root, err := NewBusinessRootIdentity(
		BusinessRootID{value: uuid(2)}, 7, digest("review-root-intent"), digest("review-root-authority"),
	)
	if err != nil {
		t.Fatal(err)
	}
	invoice, err := NewInvoiceIdentity(
		InvoiceID{value: uuid(3)}, 11, 5, digest("invoice-intent"), digest("invoice-authority"),
	)
	if err != nil {
		t.Fatal(err)
	}
	command, err := NewCloseNoValidPaymentCommand(CommandID{value: uuid(1)}, root, invoice)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func alternateCloseView() CloseCommandView {
	view := CloseCommandView{
		commandID: CommandID{value: uuid(101)},
		root: BusinessRootIdentity{
			id: BusinessRootID{value: uuid(102)}, generation: 9,
			intentDigest:    digest("alternate-review-root-intent"),
			authorityDigest: digest("alternate-review-root-authority"),
		},
		invoice: InvoiceIdentity{
			id: InvoiceID{value: uuid(103)}, version: 13, settlementGeneration: 6,
			intentDigest:    digest("alternate-invoice-intent"),
			authorityDigest: digest("alternate-invoice-authority"),
		},
	}
	view.fingerprint = closeCommandFingerprint(view)
	return view
}

func validLateCommand(t *testing.T) RecordLateEvidenceCommand {
	return validLateCommandForCandidateCount(t, 1)
}

func validLateCommandForCandidateCount(
	t *testing.T,
	candidateCount uint32,
) RecordLateEvidenceCommand {
	return validLateCommandForCandidateShape(t, candidateCount, nil)
}

func validLateCommandForCandidateShape(
	t *testing.T,
	candidateCount uint32,
	mutate func(*lateEvidenceDatabaseResult),
) RecordLateEvidenceCommand {
	t.Helper()
	placeholder := EvidenceRootIdentity{
		id: BlockchainTransactionID{value: uuid(40)}, generation: 3,
		intentDigest:                      digest("transaction-root-intent"),
		authorityDigest:                   digest("transaction-root-authority"),
		candidateUniverseCount:            1,
		candidateUniverseCommitmentDigest: digest("fixture-placeholder-candidate-universe"),
	}
	provisionalView := LateEvidenceCommandView{evidence: placeholder}
	provisional := validLateResult(provisionalView)
	if candidateCount == 2 {
		provisional.Dispositions = append(provisional.Dispositions,
			cloneDispositionForInvoice(provisional.Dispositions[0], 70))
	} else if candidateCount != 1 {
		t.Fatalf("unsupported fixture candidate count %d", candidateCount)
	}
	if mutate != nil {
		mutate(&provisional)
	}
	setLateCandidateSet(&provisional)
	evidence, err := NewEvidenceRootIdentity(
		BlockchainTransactionID{value: uuid(40)}, 3,
		digest("transaction-root-intent"), digest("transaction-root-authority"),
		candidateCount, provisional.CandidateSetDigest,
	)
	if err != nil {
		t.Fatal(err)
	}
	command, err := NewRecordLateEvidenceCommand(CommandID{value: uuid(41)}, evidence)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func validCloseResult(view CloseCommandView) closeDatabaseResult {
	tuple := ExactMatchTupleProof{
		ChainAssetID: ChainAssetID{value: uuid(10)}, Network: "TRON", ChainID: TRONMainnetChainID,
		Asset: "USDT", TokenContract: OfficialTRONUSDTContract, TokenDecimals: USDTDecimals,
		WalletID: RecordID{value: uuid(11)}, WalletVersion: 4,
		ReservationID: RecordID{value: uuid(12)}, ReservationVersion: 8,
		ReservationReusableAfter: testBaseTime.Add(time.Hour),
		CanonicalAddress:         "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE",
		ExpectedAtomicAmount:     "100000000", InvoiceCreatedAt: testBaseTime.Add(-2 * time.Hour),
		MatchingUntil: testBaseTime.Add(-time.Hour),
	}
	epoch := GlobalEpochProof{
		Operation: EpochExclusiveAdvance, RuntimeDispositionID: RecordID{value: uuid(13)},
		LockedRuntimeGeneration: 54, StableGateGeneration: 54,
		MoneyEpochSingletonID: RecordID{value: uuid(14)}, SingletonEpochAtLock: 7,
		MoneyEpochObservedAfterStableGate: 7, SingletonEpochAfterGate: 7, CommittedEpoch: 8,
		ActivityScopeCount: 1, ActivityScopeSetDigest: digest("complete-activity-scope"),
		ActivityVersionAtPredicate: 90, ActivityVersionAtCommit: 91,
		ClaimTokenDigest:     digest("current-singleton-claim"),
		RuntimeLockDigest:    digest("runtime-row-first-lock"),
		StableGateLockDigest: digest("stable-exclusive-gate"),
		MoneyEpochLockDigest: digest("money-epoch-row-lock"),
		ActivityLockDigest:   digest("activity-row-lock-and-increment"),
		StaleLeaseSetDigest:  digest("empty-or-invalidated-stale-lease-set"),
		ClaimedAt:            testBaseTime, GateAcquiredAt: testBaseTime.Add(100 * time.Microsecond),
		ActivityIncrementedAt: testBaseTime.Add(200 * time.Microsecond),
		EpochAdvancedAt:       testBaseTime.Add(500 * time.Microsecond),
	}
	lockedScope := validCloseLockedScopeFor(view, epoch, tuple)
	safe := SafeThroughProof{
		ChainAssetID: tuple.ChainAssetID, BlockHeight: 1_000_000,
		BlockHash:              digest("independently-confirmed-safe-block"),
		BlockTimestamp:         tuple.MatchingUntil.Add(10 * time.Minute),
		RequiredProviderGroups: 2, ConfirmedProviderGroups: 2,
		IndependentOperatorCount: 2, IndependentTrustRootCount: 2,
		IndependentInfrastructureCount: 2,
		ProviderGroupSetDigest:         digest("two-provider-groups"),
		ProviderIdentitySetDigest:      digest("two-provider-identities"),
		ManifestSetDigest:              digest("complete-provider-manifests"),
		ObservationSetDigest:           digest("safe-head-observations"),
		IndependencePolicyDigest:       digest("operator-root-infrastructure-independence"),
		ExternalAttestationDigest:      digest("verified-independent-safe-through-attestation"),
		VerifiedAt:                     testBaseTime.Add(250 * time.Microsecond),
	}
	absence := AbsencePredicateProof{
		PredicateVersion: 1, CompleteScopeCount: 1,
		LockedScopeProofDigest:     lockedScope.ProofDigest,
		CompleteScopeSetDigest:     epoch.ActivityScopeSetDigest,
		CompleteCandidateSetDigest: emptyCandidateSetDigest(),
		SerializableSnapshotDigest: digest("serializable-snapshot"),
		PhantomFenceDigest:         digest("activity-version-phantom-fence"),
		WriterCoverageDigest:       digest("all-money-writers-touch-activity-version"),
		ActivityVersionAtPredicate: 90, ActivityVersionAtCommit: 91,
		DatabaseClockAtCheck: testBaseTime.Add(300 * time.Microsecond),
		CheckedAt:            testBaseTime.Add(300 * time.Microsecond),
	}
	paid := PaidSideEffectEscapeProof{
		InvoiceID: view.invoice.id, SettlementGeneration: view.invoice.settlementGeneration,
		ExactTupleDigest: exactTupleDigest(tuple), LockedScopeProofDigest: lockedScope.ProofDigest,
		CompleteScopeCount:      lockedScope.DerivedScopeCount,
		CompleteScopeSetDigest:  lockedScope.DerivedScopeSetDigest,
		PendingPaidOutboxBefore: 1, PendingPaidOutboxMovedToDead: 1,
		MaterializerLockDigest:    digest("paid-materializer-row-lock"),
		MaterializerRecheckDigest: digest("paid-materializer-state-recheck"),
		PaidEventSetDigest:        digest("empty-materialized-paid-event-set"),
		DeliverySetDigest:         digest("empty-paid-delivery-set"),
		AttemptSetDigest:          digest("empty-paid-attempt-set"),
		DeadOutboxSetDigest:       digest("atomically-dead-pending-paid-outbox"),
		SnapshotDigest:            digest("paid-side-effect-complete-snapshot"),
	}
	evidence := EvidenceSnapshotProof{
		InvoiceID:                  view.invoice.id,
		SettlementGeneration:       view.invoice.settlementGeneration,
		ExactTupleDigest:           exactTupleDigest(tuple),
		LockedScopeProofDigest:     lockedScope.ProofDigest,
		CompleteScopeCount:         lockedScope.DerivedScopeCount,
		CompleteScopeSetDigest:     lockedScope.DerivedScopeSetDigest,
		TransactionSetDigest:       digest("visible-transaction-set"),
		FinalitySetDigest:          digest("visible-finality-set"),
		AllocationSetDigest:        digest("empty-allocation-set"),
		ReconciliationSetDigest:    digest("visible-reconciliation-set"),
		PaymentSideEffectCount:     paidPaymentSideEffectCount(paid),
		PaymentSideEffectSetDigest: paidPaymentSideEffectSetDigest(paid),
	}
	paid.EvidenceSnapshotBindingDigest = evidenceSnapshotBindingDigest(evidence)
	paid.ProofDigest = paidEscapeProofDigest(paid)
	evidence.PaidEscapeProofDigest = paid.ProofDigest
	original := OriginalResolution{
		InvoiceID: view.invoice.id, InvoiceVersionBefore: view.invoice.version,
		InvoiceVersionAfter:        view.invoice.version + 1,
		ClosedSettlementGeneration: view.invoice.settlementGeneration,
		PriorStatus:                InvoiceStatusManualReview, ResultStatus: InvoiceStatusExpired,
		ResolvedAt: testBaseTime.Add(600 * time.Microsecond),
	}
	current := CurrentInvoiceState{
		InvoiceID: view.invoice.id, InvoiceVersion: view.invoice.version + 1,
		SettlementGeneration: view.invoice.settlementGeneration, Status: InvoiceStatusExpired,
		ObservedAt: testBaseTime.Add(2 * time.Millisecond),
	}
	effects := ClosureEffectSet{
		BusinessRootID: view.root.id, RootGenerationBefore: view.root.generation,
		RootGenerationAfter: view.root.generation + 1, ResolutionCommandID: view.commandID,
		InvoiceID: view.invoice.id, SettlementGeneration: view.invoice.settlementGeneration,
		TombstoneID: TombstoneID{value: uuid(30)}, EventType: "payment.expired",
		ReviewResolutionID: RecordID{value: uuid(15)}, HistoryID: RecordID{value: uuid(16)},
		AuditID: RecordID{value: uuid(17)}, ExpiredOutboxID: RecordID{value: uuid(18)},
		HistoryCount: 1, AuditCount: 1, ExpiredOutboxCount: 1,
	}
	immutability := validImmutability(19)
	proof := validCommandProofFor(
		CommandCloseNoValidPayment, view.commandID, view.fingerprint,
		CloseOwnerCommand, CloseSessionUser, 20, testBaseTime.Add(-time.Millisecond),
	)
	result := closeDatabaseResult{
		CommandRoot: view.root, CommandInvoice: view.invoice, Epoch: epoch,
		LockedScope: lockedScope, ExactTuple: tuple,
		SafeThrough: safe, Absence: absence, PaidEscape: paid, Evidence: evidence,
		Original: original, Current: current, Effects: effects, Immutability: immutability, Proof: proof,
	}
	result.Tombstone = TombstoneIdentity{
		ID: TombstoneID{value: uuid(30)}, InvoiceID: view.invoice.id,
		ClosedSettlementGeneration: view.invoice.settlementGeneration,
		ReviewBusinessRootID:       view.root.id, ReviewCaseID: RecordID{value: view.root.id.value},
		ResolutionCommandID: view.commandID, ActorIdentityDigest: digest("resolved-admin-actor"),
		AuthorityDigest: view.root.authorityDigest, IdempotencyFingerprint: view.fingerprint,
		GlobalEpochProofDigest: epoch.ProofDigest,
		LockedScopeProofDigest: lockedScope.ProofDigest,
		CommittedMoneyEpoch:    epoch.CommittedEpoch, ActivityVersion: epoch.ActivityVersionAtCommit,
		DatabaseDeploymentID:             proof.ExecutedOn.DatabaseDeploymentID,
		ClusterIncarnationID:             proof.ExecutedOn.ClusterIncarnationID,
		SystemIdentifier:                 proof.ExecutedOn.SystemIdentifier,
		ExternalPrimaryEpoch:             proof.ExecutedOn.ExternalPrimaryEpoch,
		PrimaryLeaseDigest:               proof.ExecutedOn.PrimaryLeaseDigest,
		ExecutionTransactionID:           proof.ExecutedOn.TransactionID,
		ExecutionObservedWALLSN:          proof.ExecutedOn.ObservedWALLSN,
		ExecutionAuthoritySnapshotDigest: authoritySnapshotDigest(proof.ExecutedOn),
		CreatedAt:                        original.ResolvedAt,
	}
	bindCloseScopeAndSnapshots(&result)
	sealCloseResult(&result)
	return result
}

func validLateResult(view LateEvidenceCommandView) lateEvidenceDatabaseResult {
	closeCommand := CloseNoValidPaymentCommand{
		data: closeCommandData{
			commandID: CommandID{value: uuid(1)},
			root: BusinessRootIdentity{BusinessRootID{value: uuid(2)}, 7,
				digest("review-root-intent"), digest("review-root-authority")},
			invoice: InvoiceIdentity{InvoiceID{value: uuid(3)}, 11, 5,
				digest("invoice-intent"), digest("invoice-authority")},
		},
	}
	closeView, _ := closeCommandView(closeCommand)
	closed := validCloseResult(closeView)
	epoch := closed.Epoch
	epoch.Operation = EpochSharedValidation
	epoch.SingletonEpochAtLock = 10
	epoch.MoneyEpochObservedAfterStableGate = 10
	epoch.SingletonEpochAfterGate = 10
	epoch.CommittedEpoch = 10
	epoch.ActivityVersionAtPredicate = 120
	epoch.ActivityVersionAtCommit = 121
	epoch.InvalidatedStaleLeaseCount = 0
	epoch.ClaimedAt = testBaseTime.Add(4 * time.Minute)
	epoch.GateAcquiredAt = epoch.ClaimedAt.Add(100 * time.Microsecond)
	epoch.ActivityIncrementedAt = epoch.ClaimedAt.Add(200 * time.Microsecond)
	epoch.EpochAdvancedAt = time.Time{}
	epoch.EpochValidatedAt = epoch.ClaimedAt.Add(500 * time.Microsecond)
	epoch.ProofDigest = epochProofDigest(epoch)

	current := CurrentInvoiceState{
		InvoiceID:            closed.Original.InvoiceID,
		InvoiceVersion:       closed.Original.InvoiceVersionAfter + 1,
		SettlementGeneration: closed.Original.ClosedSettlementGeneration,
		Status:               InvoiceStatusManualReview,
		ObservedAt:           testBaseTime.Add(4*time.Minute + 2*time.Millisecond),
	}
	amount := EvidenceAmountProof{
		ObservedAtomicAmount: "100000000", CumulativeAtomicAmount: "100000000",
		ComponentCount: 1, Relation: AmountExact, Shape: PaymentSingle,
		ComponentSetDigest: digest("one-exact-transfer-component"),
	}
	boundary := EvidenceBoundaryProof{
		BlockHeight:               closed.SafeThrough.BlockHeight - 10,
		BlockHash:                 digest("late-canonical-transaction-block"),
		BlockTimestamp:            closed.ExactTuple.MatchingUntil.Add(-time.Minute),
		BoundaryDeterminate:       true,
		IndependentBoundaryDigest: digest("independent-late-boundary-proof"),
	}
	provenance := ProvenanceEpochProof{
		OriginalProvenanceEpoch: 7, EarliestObservedEpoch: 6, LatestClaimEpoch: 10,
		EffectiveEvidenceEpoch: 6, OriginObservationDigest: digest("earliest-origin-observation"),
		ReplayLineageDigest: digest("immutable-replay-recovery-lineage"),
	}
	disposition := EvidenceDisposition{
		ID: DispositionID{value: uuid(50)}, InvoiceID: closed.Original.InvoiceID,
		SettlementGeneration: closed.Original.ClosedSettlementGeneration,
		TransactionID:        view.evidence.id, TombstoneID: closed.Tombstone.ID,
		MatchedChainAssetID:     closed.ExactTuple.ChainAssetID,
		CanonicalToAddress:      closed.ExactTuple.CanonicalAddress,
		TokenContract:           closed.ExactTuple.TokenContract,
		HistoricalWindowMatched: true, DatabaseDerivedCandidate: true,
		CandidateSelectionRuleDigest: canonicalCandidateSelectionRuleDigest(),
		Classification:               ClassificationLateTombstoned, Amount: amount, Boundary: boundary,
		Provenance: provenance,
		CreatedAt:  testBaseTime.Add(4*time.Minute + 600*time.Microsecond),
	}
	manual := ManualReviewEffectSet{
		InvoiceID:            closed.Original.InvoiceID,
		SettlementGeneration: closed.Original.ClosedSettlementGeneration,
		TransactionID:        view.evidence.id, DispositionID: disposition.ID,
		FindingID: RecordID{value: uuid(51)}, ReviewCaseID: closed.Tombstone.ReviewCaseID,
		ReviewCaseVersionBefore: 1, ReviewCaseVersion: 2,
		HistoryID: RecordID{value: uuid(53)}, AuditID: RecordID{value: uuid(54)},
		ManualReviewOutboxID: RecordID{value: uuid(55)}, CaseMode: CaseAppended,
		FindingCount: 1, CaseEffectCount: 1, HistoryCount: 1, AuditCount: 1,
		ManualReviewOutboxCount: 1,
	}
	proof := validCommandProofFor(
		CommandRecordLateEvidence, view.commandID, view.fingerprint,
		LateEvidenceOwnerCommand, LateEvidenceSessionUser, 60,
		testBaseTime.Add(4*time.Minute-time.Millisecond),
	)
	transition := LateInvoiceTransitionProof{
		CommandID:            proof.CommandID,
		TransactionID:        disposition.TransactionID,
		DispositionID:        disposition.ID,
		TombstoneID:          closed.Tombstone.ID,
		InvoiceID:            closed.Original.InvoiceID,
		SettlementGeneration: closed.Original.ClosedSettlementGeneration,
		VersionAtLock:        closed.Original.InvoiceVersionAfter,
		VersionAfterEffect:   closed.Original.InvoiceVersionAfter + 1,
		PriorStatus:          InvoiceStatusExpired,
		ResultStatus:         InvoiceStatusManualReview,
		LockedAt:             epoch.ActivityIncrementedAt.Add(25 * time.Microsecond),
		EffectAppliedAt:      epoch.ActivityIncrementedAt.Add(100 * time.Microsecond),
	}
	result := lateEvidenceDatabaseResult{
		EvidenceRoot: view.evidence, Epoch: epoch,
		Dispositions: []LateDispositionResult{{
			Tombstone: closed.Tombstone, ExactTuple: closed.ExactTuple,
			SafeThrough: closed.SafeThrough, Original: closed.Original,
			InvoiceTransition: transition, Current: current,
			Disposition: disposition, ManualReview: manual,
			ForbiddenEffects: ForbiddenSettlementEffects{}, Immutability: closed.Immutability,
		}},
		Proof: proof,
	}
	setLateCandidateSet(&result)
	bindLateScopeAndSelection(&result)
	sealLateResult(&result)
	return result
}

func cloneDispositionForInvoice(source LateDispositionResult, seed int) LateDispositionResult {
	result := source
	invoiceID := InvoiceID{value: uuid(seed)}
	result.Original.InvoiceID = invoiceID
	result.InvoiceTransition.InvoiceID = invoiceID
	result.Current.InvoiceID = invoiceID
	result.Tombstone.InvoiceID = invoiceID
	result.Tombstone.ID = TombstoneID{value: uuid(seed + 1)}
	result.Tombstone.ReviewBusinessRootID = BusinessRootID{value: uuid(seed + 2)}
	result.Tombstone.ReviewCaseID = RecordID{value: uuid(seed + 2)}
	result.Tombstone.ResolutionCommandID = CommandID{value: uuid(seed + 3)}
	result.Tombstone.ActorIdentityDigest = digest(fmt.Sprintf("actor-%d", seed))
	result.Tombstone.AuthorityDigest = digest(fmt.Sprintf("authority-%d", seed))
	result.Tombstone.IdempotencyFingerprint = digest(fmt.Sprintf("idempotency-%d", seed))
	result.ExactTuple.WalletID = RecordID{value: uuid(seed + 4)}
	result.ExactTuple.ReservationID = RecordID{value: uuid(seed + 5)}
	result.Disposition.ID = DispositionID{value: uuid(seed + 6)}
	result.Disposition.InvoiceID = invoiceID
	result.Disposition.TombstoneID = result.Tombstone.ID
	result.InvoiceTransition.DispositionID = result.Disposition.ID
	result.InvoiceTransition.TombstoneID = result.Tombstone.ID
	result.ManualReview.InvoiceID = invoiceID
	result.ManualReview.SettlementGeneration = result.Disposition.SettlementGeneration
	result.ManualReview.TransactionID = result.Disposition.TransactionID
	result.ManualReview.DispositionID = result.Disposition.ID
	result.ManualReview.FindingID = RecordID{value: uuid(seed + 7)}
	result.ManualReview.ReviewCaseID = result.Tombstone.ReviewCaseID
	result.ManualReview.HistoryID = RecordID{value: uuid(seed + 9)}
	result.ManualReview.AuditID = RecordID{value: uuid(seed + 10)}
	result.ManualReview.ManualReviewOutboxID = RecordID{value: uuid(seed + 11)}
	return result
}

func configureAmbiguousPair(
	result *lateEvidenceDatabaseResult,
	mutate func(*lateEvidenceDatabaseResult),
) {
	first := result.Dispositions[0]
	second := cloneDispositionForInvoice(first, 70)
	result.Dispositions = []LateDispositionResult{first, second}
	if mutate != nil {
		mutate(result)
	}
	for index := range result.Dispositions {
		result.Dispositions[index].Disposition.Classification =
			ClassificationAmbiguousCutover
		result.Dispositions[index].Disposition.Ambiguity = AmbiguityMultipleInvoices
	}
	setLateCandidateSet(result)
	bindLateScopeAndSelection(result)
}

func removeBusinessRowsOfKind(
	values []businessRowProof,
	kind businessRowKind,
) []businessRowProof {
	filtered := make([]businessRowProof, 0, len(values))
	for _, value := range values {
		if value.Kind != kind {
			filtered = append(filtered, value)
		}
	}
	return filtered
}

func validImmutability(seed int) ImmutabilityProof {
	return ImmutabilityProof{
		OwnerBoundaryDigest:        digest(fmt.Sprintf("owner-boundary-%d", seed)),
		InsertOnlyConstraintDigest: digest(fmt.Sprintf("insert-only-%d", seed)),
		ImmutableTriggerDigest:     digest(fmt.Sprintf("immutable-trigger-%d", seed)),
		RestrictiveFKDigest:        digest(fmt.Sprintf("restrictive-fk-%d", seed)),
		DirectDMLACLDigest:         digest(fmt.Sprintf("direct-dml-acl-%d", seed)),
		UpdateDenied:               true, DeleteDenied: true, TruncateDenied: true,
		CascadeDeleteDenied: true, OwnerDirectDMLDenied: true, RuntimeDirectDMLDenied: true,
	}
}

func validCloseLockedScopeFor(
	view CloseCommandView,
	epoch GlobalEpochProof,
	tuple ExactMatchTupleProof,
) LockedScopeProof {
	value := LockedScopeProof{
		Operation:                     CommandCloseNoValidPayment,
		LockedRootID:                  RecordID{value: view.root.id.value},
		RootGenerationAtLock:          view.root.generation,
		RootGenerationAtCommit:        view.root.generation + 1,
		RootIntentDigest:              view.root.intentDigest,
		RootAuthorityDigest:           view.root.authorityDigest,
		DatabaseDerivedRoot:           true,
		DerivedScopeCount:             epoch.ActivityScopeCount,
		DerivedScopeSetDigest:         epoch.ActivityScopeSetDigest,
		ActivityScopeCount:            epoch.ActivityScopeCount,
		ActivityScopeSetDigest:        epoch.ActivityScopeSetDigest,
		ActivityVersionAtPredicate:    epoch.ActivityVersionAtPredicate,
		ActivityVersionAtCommit:       epoch.ActivityVersionAtCommit,
		ChainAssetCount:               1,
		ChainAssetSetDigest:           singleChainAssetSetDigest(tuple.ChainAssetID),
		ExactTupleCount:               1,
		ExactTupleSetDigest:           exactTupleSetDigest([]ExactMatchTupleProof{tuple}),
		BusinessRowCount:              8,
		BusinessRowSetDigest:          digest("locked-close-business-row-set"),
		RootRederivationDigest:        digest("locked-close-root-rederivation"),
		CanonicalAssetLockDigest:      digest("canonical-signed-asset-lock-order"),
		CanonicalTupleLockDigest:      digest("canonical-exact-tuple-lock-order"),
		CanonicalBusinessLockDigest:   digest("canonical-close-business-lock-order"),
		CanonicalSignedKeyOrderDigest: digest("canonical-cross-domain-signed-key-order"),
		CanonicalOrderVerified:        true,
		CrossDomainCollisionDigest:    digest("zero-cross-domain-lock-collisions"),
		RootLockedAt:                  epoch.ActivityIncrementedAt.Add(10 * time.Microsecond),
		ScopeRederivedAt:              epoch.ActivityIncrementedAt.Add(20 * time.Microsecond),
		CanonicalLocksAcquiredAt:      epoch.ActivityIncrementedAt.Add(30 * time.Microsecond),
		ScopeRecheckedAt:              epoch.ActivityIncrementedAt.Add(40 * time.Microsecond),
	}
	value.ProofDigest = lockedScopeProofDigest(value)
	return value
}

func bindCloseScopeAndSnapshots(result *closeDatabaseResult) {
	result.ExactTuple.TupleDigest = exactTupleDigest(result.ExactTuple)
	result.BusinessRows = expectedCloseBusinessRows(*result)
	rebindCloseScopeAndSnapshotsFromCurrentRows(result)
}

func rebindCloseScopeAndSnapshotsFromCurrentRows(result *closeDatabaseResult) {
	result.ExactTuple.TupleDigest = exactTupleDigest(result.ExactTuple)
	root := RecordID{value: result.CommandRoot.id.value}
	applyCanonicalLockedScopeEvidence(
		&result.LockedScope, CommandCloseNoValidPayment, root,
		result.CommandRoot.generation, result.CommandRoot.intentDigest,
		result.CommandRoot.authorityDigest,
		[]ChainAssetID{result.ExactTuple.ChainAssetID},
		[]ExactMatchTupleProof{result.ExactTuple}, result.BusinessRows,
	)
	result.Absence.ExactTupleDigest = result.ExactTuple.TupleDigest
	result.Absence.LockedScopeProofDigest = result.LockedScope.ProofDigest
	result.Absence.CompleteScopeCount = result.LockedScope.DerivedScopeCount
	result.Absence.CompleteScopeSetDigest = result.LockedScope.DerivedScopeSetDigest
	result.PaidEscape.InvoiceID = result.CommandInvoice.id
	result.PaidEscape.SettlementGeneration = result.CommandInvoice.settlementGeneration
	result.PaidEscape.ExactTupleDigest = result.ExactTuple.TupleDigest
	result.PaidEscape.LockedScopeProofDigest = result.LockedScope.ProofDigest
	result.PaidEscape.CompleteScopeCount = result.LockedScope.DerivedScopeCount
	result.PaidEscape.CompleteScopeSetDigest = result.LockedScope.DerivedScopeSetDigest
	result.Evidence.InvoiceID = result.CommandInvoice.id
	result.Evidence.SettlementGeneration = result.CommandInvoice.settlementGeneration
	result.Evidence.ExactTupleDigest = result.ExactTuple.TupleDigest
	result.Evidence.LockedScopeProofDigest = result.LockedScope.ProofDigest
	result.Evidence.CompleteScopeCount = result.LockedScope.DerivedScopeCount
	result.Evidence.CompleteScopeSetDigest = result.LockedScope.DerivedScopeSetDigest
	result.Evidence.PaymentSideEffectCount = paidPaymentSideEffectCount(result.PaidEscape)
	result.Evidence.PaymentSideEffectSetDigest =
		paidPaymentSideEffectSetDigest(result.PaidEscape)
	result.PaidEscape.EvidenceSnapshotBindingDigest =
		evidenceSnapshotBindingDigest(result.Evidence)
	result.PaidEscape.ProofDigest = paidEscapeProofDigest(result.PaidEscape)
	result.Evidence.PaidEscapeProofDigest = result.PaidEscape.ProofDigest
}

func applyCanonicalLockedScopeEvidence(
	value *LockedScopeProof,
	kind CommandKind,
	root RecordID,
	generation uint64,
	intentDigest [sha256.Size]byte,
	authorityDigest [sha256.Size]byte,
	assets []ChainAssetID,
	tuples []ExactMatchTupleProof,
	rows []businessRowProof,
) {
	canonicalAssets := canonicalChainAssets(assets)
	canonicalTuples, tuplesConsistent := canonicalExactTupleLocks(tuples)
	value.ChainAssetCount = uint32(len(canonicalAssets))
	value.ChainAssetSetDigest = chainAssetSetDigest(canonicalAssets)
	value.ExactTupleCount = uint32(len(canonicalTuples))
	value.ExactTupleSetDigest = exactTupleSetDigest(canonicalTuples)
	value.BusinessRowCount = uint32(len(rows))
	value.BusinessRowSetDigest = canonicalBusinessRowSetDigest(rows)
	value.RootRederivationDigest = canonicalRootRederivationDigest(
		kind, root, generation, intentDigest, authorityDigest,
		value.ChainAssetSetDigest, value.ExactTupleSetDigest,
		value.BusinessRowSetDigest,
	)
	value.CanonicalAssetLockDigest = canonicalAssetLockDigest(kind, root, canonicalAssets)
	value.CanonicalTupleLockDigest = canonicalTupleLockDigest(kind, root, canonicalTuples)
	value.CanonicalBusinessLockDigest = canonicalBusinessLockDigest(kind, root, rows)
	keys, referencesConsistent := canonicalSignedLockEvidence(
		root, canonicalAssets, canonicalTuples, rows,
	)
	value.CanonicalSignedKeyOrderDigest = canonicalSignedKeyOrderDigest(keys)
	value.CrossDomainCollisionCount, value.CrossDomainCollisionDigest =
		canonicalCollisionProof(keys)
	value.CanonicalOrderVerified = tuplesConsistent && referencesConsistent
	value.ProofDigest = lockedScopeProofDigest(*value)
}

func bindLateScopeAndSelection(
	result *lateEvidenceDatabaseResult,
) {
	tuples := make([]ExactMatchTupleProof, len(result.Dispositions))
	for index, disposition := range result.Dispositions {
		tuples[index] = disposition.ExactTuple
	}
	assetID := result.Dispositions[0].ExactTuple.ChainAssetID
	result.LockedScope = LockedScopeProof{
		Operation:                  CommandRecordLateEvidence,
		LockedRootID:               RecordID{value: result.EvidenceRoot.id.value},
		RootGenerationAtLock:       result.EvidenceRoot.generation,
		RootGenerationAtCommit:     result.EvidenceRoot.generation,
		RootIntentDigest:           result.EvidenceRoot.intentDigest,
		RootAuthorityDigest:        result.EvidenceRoot.authorityDigest,
		DatabaseDerivedRoot:        true,
		DerivedScopeCount:          result.Epoch.ActivityScopeCount,
		DerivedScopeSetDigest:      result.Epoch.ActivityScopeSetDigest,
		ActivityScopeCount:         result.Epoch.ActivityScopeCount,
		ActivityScopeSetDigest:     result.Epoch.ActivityScopeSetDigest,
		ActivityVersionAtPredicate: result.Epoch.ActivityVersionAtPredicate,
		ActivityVersionAtCommit:    result.Epoch.ActivityVersionAtCommit,
		ChainAssetCount:            1,
		ChainAssetSetDigest:        singleChainAssetSetDigest(assetID),
		ExactTupleCount:            uint32(len(tuples)),
		ExactTupleSetDigest:        exactTupleSetDigest(tuples),
		CanonicalOrderVerified:     true,
		RootLockedAt:               result.Epoch.ActivityIncrementedAt.Add(10 * time.Microsecond),
		ScopeRederivedAt:           result.Epoch.ActivityIncrementedAt.Add(20 * time.Microsecond),
		CanonicalLocksAcquiredAt:   result.Epoch.ActivityIncrementedAt.Add(30 * time.Microsecond),
		ScopeRecheckedAt:           result.Epoch.ActivityIncrementedAt.Add(40 * time.Microsecond),
	}
	result.BusinessRows, _ = expectedLateBusinessRows(*result)
	root := RecordID{value: result.EvidenceRoot.id.value}
	applyCanonicalLockedScopeEvidence(
		&result.LockedScope, CommandRecordLateEvidence, root,
		result.EvidenceRoot.generation, result.EvidenceRoot.intentDigest,
		result.EvidenceRoot.authorityDigest, []ChainAssetID{assetID}, tuples,
		result.BusinessRows,
	)
	ruleDigest := canonicalCandidateSelectionRuleDigest()
	result.CandidateSelection = LateCandidateSelectionProof{
		PredicateVersion:             1,
		EvidenceRootID:               result.EvidenceRoot.id,
		EvidenceRootGeneration:       result.EvidenceRoot.generation,
		EvidenceRootIntentDigest:     result.EvidenceRoot.intentDigest,
		EvidenceRootAuthorityDigest:  result.EvidenceRoot.authorityDigest,
		MoneyEpoch:                   result.Epoch.CommittedEpoch,
		ActivityScopeCount:           result.Epoch.ActivityScopeCount,
		ActivityScopeSetDigest:       result.Epoch.ActivityScopeSetDigest,
		ActivityVersionAtPredicate:   result.Epoch.ActivityVersionAtPredicate,
		ActivityVersionAtCommit:      result.Epoch.ActivityVersionAtCommit,
		LockedScopeProofDigest:       result.LockedScope.ProofDigest,
		CandidateSelectionRuleDigest: ruleDigest,
		CompleteCandidateCount:       result.CandidateSetCount,
		CompleteCandidateSetDigest:   result.CandidateSetDigest,
		PostLockRereadDigest: canonicalPostLockCandidateRereadDigest(
			result.EvidenceRoot, result.LockedScope, result.Epoch,
			result.CandidateSetCount, result.CandidateSetDigest,
		),
		PostLockRereadAt: result.LockedScope.ScopeRecheckedAt.Add(10 * time.Microsecond),
	}
	result.CandidateSelection.ProofDigest = candidateSelectionProofDigest(result.CandidateSelection)
}

func rebindLateScopeAndSelectionFromCurrentRows(result *lateEvidenceDatabaseResult) {
	tuples := make([]ExactMatchTupleProof, len(result.Dispositions))
	for index, disposition := range result.Dispositions {
		tuples[index] = disposition.ExactTuple
	}
	assetID := result.Dispositions[0].ExactTuple.ChainAssetID
	root := RecordID{value: result.EvidenceRoot.id.value}
	applyCanonicalLockedScopeEvidence(
		&result.LockedScope, CommandRecordLateEvidence, root,
		result.EvidenceRoot.generation, result.EvidenceRoot.intentDigest,
		result.EvidenceRoot.authorityDigest, []ChainAssetID{assetID}, tuples,
		result.BusinessRows,
	)
	result.CandidateSelection.LockedScopeProofDigest = result.LockedScope.ProofDigest
	result.CandidateSelection.CandidateSelectionRuleDigest =
		canonicalCandidateSelectionRuleDigest()
	result.CandidateSelection.CompleteCandidateCount = result.CandidateSetCount
	result.CandidateSelection.CompleteCandidateSetDigest = result.CandidateSetDigest
	result.CandidateSelection.PostLockRereadDigest = canonicalPostLockCandidateRereadDigest(
		result.EvidenceRoot, result.LockedScope, result.Epoch,
		result.CandidateSetCount, result.CandidateSetDigest,
	)
	result.CandidateSelection.ProofDigest = candidateSelectionProofDigest(result.CandidateSelection)
}

func validCommandProofFor(
	kind CommandKind,
	commandID CommandID,
	fingerprint [sha256.Size]byte,
	ownerCommand string,
	ownerSession string,
	seed int,
	ownerTransactionStart time.Time,
) commandProof {
	deployment := uuid(seed)
	cluster := uuid(seed + 1)
	ledgerAt := ownerTransactionStart.Add(2 * time.Millisecond)
	resolvedAt := ownerTransactionStart.Add(4 * time.Millisecond)
	lease := digest(fmt.Sprintf("continuous-external-primary-lease-%d", seed))
	executed := AuthoritySnapshot{
		BackendPID: int32(1000 + seed), BackendStart: ownerTransactionStart.Add(-time.Hour),
		TransactionStartedAt: ownerTransactionStart, DatabaseOID: 16384,
		DatabaseDeploymentID: deployment, ClusterIncarnationID: cluster,
		SystemIdentifier: 7520086580912389001, ExternalPrimaryEpoch: uint64(100 + seed),
		PrimaryLeaseDigest: lease, TimelineID: 3, ObservedWALLSN: 10_000,
		TransactionID: uint64(20_000 + seed), SessionUser: ownerSession,
		CurrentUser: RequiredCurrentUser, Isolation: IsolationSerializable,
		SynchronousCommit: RequiredSynchronousCommit, RowSecurity: true, SearchPath: CanonicalSearchPath,
	}
	resolved := AuthoritySnapshot{
		BackendPID: int32(2000 + seed), BackendStart: ownerTransactionStart.Add(-time.Minute),
		TransactionStartedAt: ledgerAt.Add(100 * time.Microsecond), DatabaseOID: 16384,
		DatabaseDeploymentID: deployment, ClusterIncarnationID: cluster,
		SystemIdentifier: executed.SystemIdentifier, ExternalPrimaryEpoch: executed.ExternalPrimaryEpoch,
		PrimaryLeaseDigest: lease, TimelineID: 3, ObservedWALLSN: 20_000,
		TransactionID: uint64(30_000 + seed), SessionUser: ResolverSessionUser,
		CurrentUser: RequiredCurrentUser, Isolation: IsolationReadCommitted,
		SynchronousCommit: RequiredSynchronousCommit,
		RowSecurity:       true, SearchPath: CanonicalSearchPath,
	}
	durability := DurabilityWitness{
		DatabaseDeploymentID: deployment, ClusterIncarnationID: cluster,
		SystemIdentifier: executed.SystemIdentifier, ExternalPrimaryEpoch: executed.ExternalPrimaryEpoch,
		PrimaryLeaseDigest: lease, PrimaryLeaseOwnerDigest: digest("external-lease-owner-identity"),
		TimelineID: 3, TimelineAncestryDigest: digest("verified-timeline-ancestry"),
		CommitWALLSN: 15_000, CommitMarkerDigest: digest("exact-commit-marker"),
		SynchronousStandbySetDigest: digest("synchronous-standby-identity-set"),
		RequiredStandbyQuorum:       2, ConfirmedStandbyCount: 2, MinimumStandbyApplyLSN: 18_000,
		FencingAuthorityDigest:     digest("external-fencing-authority"),
		FencingAuthorityKeyVersion: 4,
		LeaseValidFrom:             ownerTransactionStart.Add(-time.Minute),
		LeaseValidUntil:            resolvedAt.Add(time.Minute), ValidatedAt: resolvedAt.Add(-time.Microsecond),
		LeaseEnforcedAtWriteBoundary: true, AuthoritativeWritablePrimary: true,
		ExternalAttestationDigest: digest("post-commit-external-durability-attestation"),
	}
	return commandProof{
		ContractVersion: ContractVersion, ABIVersion: OwnerCommandABIVersion,
		Kind: kind, CommandID: commandID, CommandFingerprint: fingerprint,
		OwnerCommand: ownerCommand, ResolverCommand: ResolverCommand,
		ExecutedOn: executed, ResolvedOn: resolved, Durability: durability,
		LedgerID:           RecordID{value: uuid(seed + 2)},
		ResolutionRecordID: RecordID{value: uuid(seed + 3)}, AttemptCount: 1,
		ResolutionRecordImmutabilityDigest: digest("immutable-resolution-record-catalog-proof"),
		StaleEpochZeroEffectDigest:         digest("stale-epoch-before-dml-zero-effect-proof"),
		CommitStatus:                       CommitStatusCommitted, ResolutionMode: ResolutionAcknowledgedLedger,
		LedgerRecordedAt: ledgerAt, ResolvedAt: resolvedAt,
	}
}

func sealCloseResult(result *closeDatabaseResult) {
	result.ExactTuple.TupleDigest = exactTupleDigest(result.ExactTuple)
	result.SafeThrough.ProofDigest = safeThroughDigest(result.SafeThrough)
	result.Epoch.ProofDigest = epochProofDigest(result.Epoch)
	result.LockedScope.ProofDigest = lockedScopeProofDigest(result.LockedScope)
	result.Absence.ExactTupleDigest = result.ExactTuple.TupleDigest
	result.Absence.ProofDigest = absenceProofDigest(result.Absence)
	result.PaidEscape.ProofDigest = paidEscapeProofDigest(result.PaidEscape)
	result.Evidence.CombinedDigest = evidenceSnapshotDigest(result.Evidence)
	result.Original.ResolutionDigest = originalResolutionDigest(result.Original)
	result.Effects.EffectSetDigest = closureEffectDigest(result.Effects)
	result.Immutability.ProofDigest = immutabilityProofDigest(result.Immutability)
	result.Tombstone.ExactTupleDigest = result.ExactTuple.TupleDigest
	result.Tombstone.GlobalEpochProofDigest = result.Epoch.ProofDigest
	result.Tombstone.LockedScopeProofDigest = result.LockedScope.ProofDigest
	result.Tombstone.SafeThroughDigest = result.SafeThrough.ProofDigest
	result.Tombstone.AbsenceProofDigest = result.Absence.ProofDigest
	result.Tombstone.EvidenceSnapshotDigest = result.Evidence.CombinedDigest
	result.Tombstone.PaidEscapeProofDigest = result.PaidEscape.ProofDigest
	result.Tombstone.OriginalResolutionDigest = result.Original.ResolutionDigest
	result.Tombstone.ClosureEffectSetDigest = result.Effects.EffectSetDigest
	result.Tombstone.RecordDigest = tombstoneRecordDigest(result.Tombstone)
	result.Proof.ResultDigest = closeBusinessResultDigest(*result)
	result.Proof.LedgerProofDigest = ledgerProofDigest(result.Proof)
	result.Proof.ResolutionRecordDigest = resolutionRecordDigest(result.Proof)
	result.Proof.ResolutionProofDigest = resolutionProofDigest(result.Proof)
	refreshCloseCurrentReadback(result)
}

func sealLateResult(result *lateEvidenceDatabaseResult) {
	result.Epoch.ProofDigest = epochProofDigest(result.Epoch)
	result.LockedScope.ProofDigest = lockedScopeProofDigest(result.LockedScope)
	result.CandidateSelection.ProofDigest = candidateSelectionProofDigest(result.CandidateSelection)
	for index := range result.Dispositions {
		value := &result.Dispositions[index]
		value.ExactTuple.TupleDigest = exactTupleDigest(value.ExactTuple)
		value.SafeThrough.ProofDigest = safeThroughDigest(value.SafeThrough)
		value.Original.ResolutionDigest = originalResolutionDigest(value.Original)
		value.InvoiceTransition.ProofDigest =
			lateInvoiceTransitionProofDigest(value.InvoiceTransition)
		value.Tombstone.ExactTupleDigest = value.ExactTuple.TupleDigest
		value.Tombstone.SafeThroughDigest = value.SafeThrough.ProofDigest
		value.Tombstone.OriginalResolutionDigest = value.Original.ResolutionDigest
		value.Tombstone.RecordDigest = tombstoneRecordDigest(value.Tombstone)
		value.Disposition.Amount.ProofDigest = amountProofDigest(value.Disposition.Amount)
		value.Disposition.Boundary.ProofDigest = boundaryProofDigest(value.Disposition.Boundary)
		value.Disposition.Provenance.ProofDigest = provenanceProofDigest(value.Disposition.Provenance)
		value.Disposition.RecordDigest = dispositionRecordDigest(value.Disposition)
		value.ManualReview.EffectSetDigest = manualReviewEffectDigest(value.ManualReview)
		value.ForbiddenEffects.ForbiddenSetDigest = forbiddenSetDigest(value.ForbiddenEffects)
		value.Immutability.ProofDigest = immutabilityProofDigest(value.Immutability)
	}
	result.Proof.ResultDigest = lateBusinessResultDigest(*result)
	result.Proof.LedgerProofDigest = ledgerProofDigest(result.Proof)
	result.Proof.ResolutionRecordDigest = resolutionRecordDigest(result.Proof)
	result.Proof.ResolutionProofDigest = resolutionProofDigest(result.Proof)
	refreshLateCurrentReadbacks(result)
}

func refreshCloseCurrentReadback(result *closeDatabaseResult) {
	if result.Current.ObservedAt.Before(result.Proof.ResolvedAt) {
		result.Current.ObservedAt = result.Proof.ResolvedAt
	}
	result.Current.StateDigest = currentStateDigest(result.Current)
	result.CurrentReadback = newCurrentStateReadbackProof(
		result.Current, result.Original, result.Tombstone, result.Proof, 1,
	)
}

func refreshLateCurrentReadbacks(result *lateEvidenceDatabaseResult) {
	for index := range result.Dispositions {
		value := &result.Dispositions[index]
		if value.Current.ObservedAt.Before(result.Proof.ResolvedAt) {
			value.Current.ObservedAt = result.Proof.ResolvedAt
		}
		value.Current.StateDigest = currentStateDigest(value.Current)
		value.CurrentReadback = newCurrentStateReadbackProof(
			value.Current, value.Original, value.Tombstone, result.Proof, uint64(index+1),
		)
	}
}

func newCurrentStateReadbackProof(
	current CurrentInvoiceState,
	original OriginalResolution,
	tombstone TombstoneIdentity,
	proof commandProof,
	offset uint64,
) CurrentStateReadbackProof {
	transactionStartedAt := current.ObservedAt
	observedOn := proof.ResolvedOn
	observedOn.BackendPID += int32(100 + offset)
	observedOn.BackendStart = transactionStartedAt.Add(-time.Minute)
	observedOn.TransactionStartedAt = transactionStartedAt
	observedOn.ObservedWALLSN = proof.ResolvedOn.ObservedWALLSN
	if proof.Durability.CommitWALLSN > observedOn.ObservedWALLSN {
		observedOn.ObservedWALLSN = proof.Durability.CommitWALLSN
	}
	observedOn.ObservedWALLSN += offset
	observedOn.TransactionID = proof.ResolvedOn.TransactionID + offset
	observedOn.ReadOnly = true
	readbackAt := transactionStartedAt.Add(time.Microsecond)
	leaseValidFrom := proof.Durability.LeaseValidFrom
	leaseValidUntil := proof.Durability.LeaseValidUntil
	if !readbackAt.Before(leaseValidUntil) {
		observedOn.PrimaryLeaseDigest = digest(fmt.Sprintf(
			"renewed-current-readback-lease-%d", offset,
		))
		leaseValidFrom = proof.Durability.LeaseValidUntil
		leaseValidUntil = transactionStartedAt.Add(time.Minute)
	}
	value := CurrentStateReadbackProof{
		CommandID:                          proof.CommandID,
		CommandFingerprint:                 proof.CommandFingerprint,
		LedgerID:                           proof.LedgerID,
		ResolutionRecordID:                 proof.ResolutionRecordID,
		ImmutableResultDigest:              proof.ResultDigest,
		LedgerProofDigest:                  proof.LedgerProofDigest,
		ResolutionRecordImmutabilityDigest: proof.ResolutionRecordImmutabilityDigest,
		ResolutionRecordDigest:             proof.ResolutionRecordDigest,
		ResolutionProofDigest:              proof.ResolutionProofDigest,
		OriginalResolutionDigest:           original.ResolutionDigest,
		InvoiceID:                          original.InvoiceID,
		SettlementGeneration:               original.ClosedSettlementGeneration,
		TombstoneID:                        tombstone.ID,
		TombstoneRecordDigest:              tombstone.RecordDigest,
		CurrentStateDigest:                 current.StateDigest,
		ObservedOn:                         observedOn,
		PrimaryLeaseOwnerDigest:            proof.Durability.PrimaryLeaseOwnerDigest,
		FencingAuthorityDigest:             proof.Durability.FencingAuthorityDigest,
		FencingAuthorityKeyVersion:         proof.Durability.FencingAuthorityKeyVersion,
		LeaseValidFrom:                     leaseValidFrom,
		LeaseValidUntil:                    leaseValidUntil,
		AuthoritativeWritablePrimary:       true,
		ExternalAttestationDigest:          digest("current-readback-external-attestation"),
		ReadbackAt:                         readbackAt,
	}
	sealCurrentStateReadbackProof(&value)
	return value
}

func sealCurrentStateReadbackProof(value *CurrentStateReadbackProof) {
	value.LeaseAuthorityBindingDigest = readbackLeaseAuthorityBindingDigest(*value)
	value.ProofDigest = currentStateReadbackProofDigest(*value)
}

func setLateCandidateSet(result *lateEvidenceDatabaseResult) {
	result.CandidateSetCount = uint32(len(result.Dispositions))
	result.CandidateSetDigest = lateCandidateSetDigest(result.Dispositions)
	for index := range result.Dispositions {
		result.Dispositions[index].Disposition.CandidateSetCount = result.CandidateSetCount
		result.Dispositions[index].Disposition.CandidateSetDigest = result.CandidateSetDigest
		result.Dispositions[index].ManualReview.CandidateSetCount = result.CandidateSetCount
		result.Dispositions[index].ManualReview.CandidateSetDigest = result.CandidateSetDigest
	}
}

func digest(value string) [sha256.Size]byte { return sha256.Sum256([]byte(value)) }

func uuid(value int) [16]byte {
	parsed, err := parseCanonicalUUID(fmt.Sprintf("018f3f5d-7c7e-7a00-8000-%012x", value))
	if err != nil {
		panic(err)
	}
	return parsed
}
