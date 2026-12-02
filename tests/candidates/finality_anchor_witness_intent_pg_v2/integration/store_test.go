package integration

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

func TestRealConcurrentCreationAndExactConflictsV2(t *testing.T) {
	environment := openEnvironmentV2(t)
	resetCandidateV2(t, environment)
	fixture := newSpecFixtureV2(
		t, "principal.candidate", "intent.concurrent", digestV2("effect.concurrent"),
		"idem.concurrent", "request.concurrent",
	)
	provisionEffectV2(t, environment, fixture)
	_, creator := newStoreAndCreatorV2(t, environment.creatorA, fixture.view.PrincipalID)

	const workers = 100
	results := make(chan finalityanchorwitnessintentv2.CreationResultV2, workers)
	var group sync.WaitGroup
	group.Add(workers)
	for index := 0; index < workers; index++ {
		go func() {
			defer group.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			results <- creator.Create(ctx, fixture.spec)
		}()
	}
	group.Wait()
	close(results)

	var knownNew, existing, permits int
	for result := range results {
		status, err := result.StatusV2()
		if err != nil {
			t.Fatal(err)
		}
		switch status {
		case finalityanchorwitnessintentv2.CreationKnownNewDispatchPermitV2:
			knownNew++
			permit, permitErr := result.DispatchPermitV2()
			if permitErr != nil || permit.ConsumeV2() != nil {
				t.Fatalf("known-new permit failed: %v", permitErr)
			}
			permits++
		case finalityanchorwitnessintentv2.CreationExistingResolveOnlyV2:
			existing++
			requireNoPermitV2(t, result)
		default:
			t.Fatalf("unexpected concurrent status: %q", status)
		}
	}
	if knownNew != 1 || existing != workers-1 || permits != 1 {
		t.Fatalf("knownNew=%d existing=%d permits=%d", knownNew, existing, permits)
	}
	requireDurableCountV2(t, environment, 1)

	replay := creator.Create(context.Background(), fixture.spec)
	requireStatusV2(t, replay, finalityanchorwitnessintentv2.CreationExistingResolveOnlyV2)
	requireNoPermitV2(t, replay)

	differentBody := newSpecFixtureV2(
		t, fixture.view.PrincipalID, "intent.different-body", digestV2("effect.different-body"),
		fixture.view.IdempotencyKey, "request.different-body",
	)
	differentResult := creator.Create(context.Background(), differentBody.spec)
	requireStatusV2(t, differentResult, finalityanchorwitnessintentv2.CreationConflictManualV2)
	requireNoPermitV2(t, differentResult)

	differentIntent := newSpecFixtureV2(
		t, fixture.view.PrincipalID, fixture.view.IntentID, digestV2("effect.different-intent"),
		"idem.different-intent", "request.different-intent",
	)
	differentIntentResult := creator.Create(context.Background(), differentIntent.spec)
	requireStatusV2(t, differentIntentResult, finalityanchorwitnessintentv2.CreationConflictManualV2)
	requireNoPermitV2(t, differentIntentResult)

	crossPrincipal := newSpecFixtureV2(
		t, "principal.other", "intent.cross-principal", fixture.view.EffectID,
		"idem.cross-principal", "request.cross-principal",
	)
	_, otherCreator := newStoreAndCreatorV2(t, environment.creatorB, crossPrincipal.view.PrincipalID)
	crossResult := otherCreator.Create(context.Background(), crossPrincipal.spec)
	requireStatusV2(t, crossResult, finalityanchorwitnessintentv2.CreationConflictManualV2)
	requireNoPermitV2(t, crossResult)
	requireDurableCountV2(t, environment, 1)
	t.Log("FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_CONCURRENT_SINGLE_PERMIT_OK|1")
}

func TestRealRollbackBarrierMakesOnlyFollowerKnownNewV2(t *testing.T) {
	environment := openEnvironmentV2(t)
	resetCandidateV2(t, environment)
	fixture := newSpecFixtureV2(
		t, "principal.candidate", "intent.rollback-barrier", digestV2("effect.rollback-barrier"),
		"idem.rollback-barrier", "request.rollback-barrier",
	)
	provisionEffectV2(t, environment, fixture)
	delegate, follower := newStoreAndCreatorV2(t, environment.creatorA, fixture.view.PrincipalID)

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseAll)
	blocking := &blockingStoreV2{delegate: delegate, entered: entered, release: release, rollback: true}
	leader, err := finalityanchorwitnessintentv2.NewCreatorV2(blocking)
	if err != nil {
		t.Fatal(err)
	}
	leaderResult := make(chan finalityanchorwitnessintentv2.CreationResultV2, 1)
	go func() { leaderResult <- leader.Create(context.Background(), fixture.spec) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("leader never reached pre-commit barrier")
	}

	followerStarted := make(chan struct{})
	followerResult := make(chan finalityanchorwitnessintentv2.CreationResultV2, 1)
	go func() {
		close(followerStarted)
		followerResult <- follower.Create(context.Background(), fixture.spec)
	}()
	<-followerStarted
	select {
	case result := <-followerResult:
		status, _ := result.StatusV2()
		t.Fatalf("follower crossed unresolved rollback barrier: %q", status)
	case <-time.After(250 * time.Millisecond):
	}

	releaseAll()
	leaderOutcome := receiveCreationV2(t, leaderResult, "leader")
	requireStatusV2(t, leaderOutcome, finalityanchorwitnessintentv2.CreationConflictManualV2)
	requireNoPermitV2(t, leaderOutcome)
	followerOutcome := receiveCreationV2(t, followerResult, "follower")
	requireStatusV2(t, followerOutcome, finalityanchorwitnessintentv2.CreationKnownNewDispatchPermitV2)
	permit, err := followerOutcome.DispatchPermitV2()
	if err != nil || permit.ConsumeV2() != nil {
		t.Fatalf("follower permit failed: %v", err)
	}

	third := follower.Create(context.Background(), fixture.spec)
	requireStatusV2(t, third, finalityanchorwitnessintentv2.CreationExistingResolveOnlyV2)
	requireNoPermitV2(t, third)
	requireDurableCountV2(t, environment, 1)
	t.Log("FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_ROLLBACK_BARRIER_OK|1")
}

func TestRealProtectedRowsStayLockedThroughCreationCommitV2(t *testing.T) {
	environment := openEnvironmentV2(t)
	resetCandidateV2(t, environment)
	fixture := newSpecFixtureV2(
		t, "principal.candidate", "intent.locked-authority", digestV2("effect.locked-authority"),
		"idem.locked-authority", "request.locked-authority",
	)
	provisionEffectV2(t, environment, fixture)
	delegate, _ := newStoreAndCreatorV2(t, environment.creatorA, fixture.view.PrincipalID)
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseAll)
	blocking := &blockingStoreV2{delegate: delegate, entered: entered, release: release}
	creator, err := finalityanchorwitnessintentv2.NewCreatorV2(blocking)
	if err != nil {
		t.Fatal(err)
	}
	creation := make(chan finalityanchorwitnessintentv2.CreationResultV2, 1)
	go func() { creation <- creator.Create(context.Background(), fixture.spec) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("creator never locked protected rows")
	}

	blockers := []struct {
		name string
		SQL  string
		arg  any
	}{
		{"policy root", "select principal_id from " + integrationSchemaV2 + ".policy_roots where principal_id=$1 for update", fixture.view.PrincipalID},
		{"effect authorization", "select effect_id from " + integrationSchemaV2 + ".effect_authorizations where effect_id=$1 for update", fixture.view.EffectID},
		{"endpoint manifest", "select manifest_sha256 from " + integrationSchemaV2 + ".endpoint_manifests where manifest_sha256=(select endpoint_manifest_sha256 from " + integrationSchemaV2 + ".policy_roots where principal_id=$1) for update", fixture.view.PrincipalID},
	}
	done := make([]<-chan error, 0, len(blockers))
	for _, blocker := range blockers {
		done = append(done, startBlockingAdminQueryV2(environment, blocker.SQL, blocker.arg))
	}
	for index, completed := range done {
		select {
		case queryErr := <-completed:
			t.Fatalf("%s was not held through commit: %v", blockers[index].name, queryErr)
		case <-time.After(150 * time.Millisecond):
		}
	}
	releaseAll()
	result := receiveCreationV2(t, creation, "locked creator")
	requireStatusV2(t, result, finalityanchorwitnessintentv2.CreationKnownNewDispatchPermitV2)
	for index, completed := range done {
		select {
		case queryErr := <-completed:
			if queryErr != nil {
				t.Fatalf("%s blocker failed after release: %v", blockers[index].name, queryErr)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s blocker remained stuck", blockers[index].name)
		}
	}
	t.Log("FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_AUTHORITY_LOCKS_OK|1")
}

func TestRealProtectedRevocationUsesRootThenEffectOrderV2(t *testing.T) {
	environment := openEnvironmentV2(t)
	resetCandidateV2(t, environment)
	fixture := newSpecFixtureV2(
		t, "principal.candidate", "intent.revocation", digestV2("effect.revocation"),
		"idem.revocation", "request.revocation",
	)
	provisionEffectV2(t, environment, fixture)
	delegate, regularCreator := newStoreAndCreatorV2(t, environment.creatorA, fixture.view.PrincipalID)
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseAll)
	blocking := &blockingStoreV2{delegate: delegate, entered: entered, release: release}
	creator, err := finalityanchorwitnessintentv2.NewCreatorV2(blocking)
	if err != nil {
		t.Fatal(err)
	}
	creation := make(chan finalityanchorwitnessintentv2.CreationResultV2, 1)
	go func() { creation <- creator.Create(context.Background(), fixture.spec) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("creator never reached protected lock point")
	}

	revision := policyRevisionV2(t, environment, fixture.view.PrincipalID)
	revocationDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		tx, beginErr := environment.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
		if beginErr != nil {
			revocationDone <- beginErr
			return
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		var revoked bool
		queryErr := tx.QueryRow(ctx,
			"select "+integrationSchemaV2+".revoke_effect_authorization_v2($1,$2,$3)",
			fixture.view.PrincipalID, fixture.view.EffectID, revision,
		).Scan(&revoked)
		if queryErr == nil && !revoked {
			queryErr = errors.New("protected revocation returned false")
		}
		if queryErr == nil {
			queryErr = tx.Commit(ctx)
		}
		revocationDone <- queryErr
	}()
	select {
	case revokeErr := <-revocationDone:
		t.Fatalf("revocation crossed creator's root/effect locks: %v", revokeErr)
	case <-time.After(250 * time.Millisecond):
	}
	releaseAll()
	requireStatusV2(t, receiveCreationV2(t, creation, "revocation creator"), finalityanchorwitnessintentv2.CreationKnownNewDispatchPermitV2)
	select {
	case revokeErr := <-revocationDone:
		if revokeErr != nil {
			t.Fatal(revokeErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("protected revocation remained blocked")
	}

	after := regularCreator.Create(context.Background(), fixture.spec)
	requireStatusV2(t, after, finalityanchorwitnessintentv2.CreationConflictManualV2)
	requireNoPermitV2(t, after)
	if active := effectActiveV2(t, environment, fixture.view.EffectID); active {
		t.Fatal("protected revocation did not make effect inactive")
	}
	t.Log("FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_REVOCATION_LOCK_ORDER_OK|1")
}

func TestRealProtectedRevocationBeforeCreationNeverMintsV2(t *testing.T) {
	environment := openEnvironmentV2(t)
	resetCandidateV2(t, environment)
	fixture := newSpecFixtureV2(
		t, "principal.candidate", "intent.revocation-first", digestV2("effect.revocation-first"),
		"idem.revocation-first", "request.revocation-first",
	)
	provisionEffectV2(t, environment, fixture)
	_, creator := newStoreAndCreatorV2(t, environment.creatorA, fixture.view.PrincipalID)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var revoked bool
	if err := environment.admin.QueryRow(ctx,
		"select "+integrationSchemaV2+".revoke_effect_authorization_v2($1,$2,$3)",
		fixture.view.PrincipalID, fixture.view.EffectID,
		policyRevisionV2(t, environment, fixture.view.PrincipalID),
	).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Fatal("protected revocation returned false")
	}
	result := creator.Create(context.Background(), fixture.spec)
	requireStatusV2(t, result, finalityanchorwitnessintentv2.CreationConflictManualV2)
	requireNoPermitV2(t, result)
	requireDurableCountV2(t, environment, 0)
	t.Log("FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_REVOCATION_FIRST_OK|1")
}

func TestRealCorruptOrPartialDurableStateFailsManualV2(t *testing.T) {
	for _, test := range []struct {
		name    string
		corrupt func(context.Context, pgx.Tx, specFixtureV2) error
	}{
		{
			name: "canonical durable row tamper",
			corrupt: func(ctx context.Context, tx pgx.Tx, fixture specFixtureV2) error {
				_, err := tx.Exec(ctx, "update "+integrationSchemaV2+`.durable_intents
set canonical_intent_raw='\x7b7d'::bytea,
    canonical_intent_sha256=`+integrationSchemaV2+`._sha256_v2('\x7b7d'::bytea)
where intent_id=$1`, fixture.view.IntentID)
				return err
			},
		},
		{
			name: "missing effect association",
			corrupt: func(ctx context.Context, tx pgx.Tx, fixture specFixtureV2) error {
				_, err := tx.Exec(ctx, "delete from "+integrationSchemaV2+".effect_authorizations where effect_id=$1", fixture.view.EffectID)
				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			environment := openEnvironmentV2(t)
			resetCandidateV2(t, environment)
			fixture := newSpecFixtureV2(
				t, "principal.candidate", "intent.partial-"+digestV2(test.name)[:12], digestV2("effect."+test.name),
				"idem.partial-"+digestV2(test.name)[:12], "request.partial-"+digestV2(test.name)[:12],
			)
			provisionEffectV2(t, environment, fixture)
			_, creator := newStoreAndCreatorV2(t, environment.creatorA, fixture.view.PrincipalID)
			first := creator.Create(context.Background(), fixture.spec)
			requireStatusV2(t, first, finalityanchorwitnessintentv2.CreationKnownNewDispatchPermitV2)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			tx, err := environment.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, "set local session_replication_role=replica"); err == nil {
				err = test.corrupt(ctx, tx, fixture)
			}
			if err == nil {
				err = tx.Commit(ctx)
			} else {
				_ = tx.Rollback(context.Background())
			}
			if err != nil {
				t.Fatal(err)
			}

			replay := creator.Create(context.Background(), fixture.spec)
			requireStatusV2(t, replay, finalityanchorwitnessintentv2.CreationConflictManualV2)
			requireNoPermitV2(t, replay)
			requireDurableCountV2(t, environment, 1)
		})
	}
	t.Log("FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_PARTIAL_INVARIANT_OK|1")
}

func receiveCreationV2(
	t *testing.T,
	results <-chan finalityanchorwitnessintentv2.CreationResultV2,
	label string,
) finalityanchorwitnessintentv2.CreationResultV2 {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(15 * time.Second):
		t.Fatalf("%s did not finish", label)
		return finalityanchorwitnessintentv2.CreationResultV2{}
	}
}

func requireDurableCountV2(t *testing.T, environment environmentV2, expected int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var count int
	if err := environment.admin.QueryRow(ctx,
		"select count(*) from "+integrationSchemaV2+".durable_intents",
	).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != expected {
		t.Fatalf("durable rows=%d expected=%d", count, expected)
	}
}

func startBlockingAdminQueryV2(environment environmentV2, query string, argument any) <-chan error {
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		tx, err := environment.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		var value string
		err = tx.QueryRow(ctx, query, argument).Scan(&value)
		if err == nil {
			err = tx.Rollback(ctx)
		}
		done <- err
	}()
	return done
}

func policyRevisionV2(t *testing.T, environment environmentV2, principal string) int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var revision int64
	if err := environment.admin.QueryRow(ctx,
		"select current_policy_revision from "+integrationSchemaV2+".policy_roots where principal_id=$1",
		principal,
	).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	return revision
}

func effectActiveV2(t *testing.T, environment environmentV2, effectID string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var active bool
	if err := environment.admin.QueryRow(ctx,
		"select active from "+integrationSchemaV2+".effect_authorizations where effect_id=$1",
		effectID,
	).Scan(&active); err != nil {
		t.Fatal(err)
	}
	return active
}
