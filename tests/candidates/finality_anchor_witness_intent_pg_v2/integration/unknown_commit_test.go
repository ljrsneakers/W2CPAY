package integration

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

func TestRealUnknownCommitRecoversOnlyAsExactExistingV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_CASE") != "unknown-commit" {
		t.Skip("lost-COMMIT-ack case is run only behind the one-shot wire proxy")
	}
	adminDSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_ADMIN_DSN")
	proxyDSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_PROXY_CREATOR_DSN")
	directDSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_CREATOR_A_DSN")
	proxyHost := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_HOST")
	if adminDSN == "" || proxyDSN == "" || directDSN == "" || proxyHost == "" {
		t.Fatal("unknown-commit DSNs and proxy host are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	open := func(dsn string, expectedHost string) *pgxpool.Pool {
		config, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if expectedHost != "" && config.ConnConfig.Host != expectedHost {
			t.Fatalf("DSN host=%q expected=%q", config.ConnConfig.Host, expectedHost)
		}
		config.MaxConns = 1
		config.MinConns = 0
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	admin := open(adminDSN, "")
	direct := open(directDSN, "")
	proxy := open(proxyDSN, proxyHost)
	if direct.Config().ConnConfig.Host == proxyHost {
		t.Fatal("fresh exact recovery must bypass the acknowledgement-suppression proxy")
	}
	environment := environmentV2{admin: admin}
	resetCandidateV2(t, environment)
	fixture := newSpecFixtureV2(
		t, "principal.candidate", "intent.unknown-commit", digestV2("effect.unknown-commit"),
		"idem.unknown-commit", "request.unknown-commit",
	)
	provisionEffectV2(t, environment, fixture)

	proxyStore, err := finalityanchorwitnessintentpgv2.New(proxy, finalityanchorwitnessintentpgv2.ConfigV2{
		PrincipalID: fixture.view.PrincipalID, Mode: finalityanchorwitnessintentpgv2.ModeCreatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyCreator, err := finalityanchorwitnessintentv2.NewCreatorV2(proxyStore)
	if err != nil {
		t.Fatal(err)
	}
	unknown := proxyCreator.Create(ctx, fixture.spec)
	requireStatusV2(t, unknown, finalityanchorwitnessintentv2.CreationUnknownV2)
	requireNoPermitV2(t, unknown)

	var storedRaw []byte
	var durableCount int
	if err := admin.QueryRow(ctx,
		"select (select count(*) from "+integrationSchemaV2+".durable_intents where intent_id=$1), "+
			"(select canonical_intent_raw from "+integrationSchemaV2+".durable_intents where intent_id=$1)",
		fixture.view.IntentID,
	).Scan(&durableCount, &storedRaw); err != nil {
		t.Fatal(err)
	}
	if durableCount != 1 || len(storedRaw) == 0 {
		t.Fatalf("unknown commit durable count=%d raw=%d", durableCount, len(storedRaw))
	}

	directStore, err := finalityanchorwitnessintentpgv2.New(direct, finalityanchorwitnessintentpgv2.ConfigV2{
		PrincipalID: fixture.view.PrincipalID, Mode: finalityanchorwitnessintentpgv2.ModeCreatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	directCreator, err := finalityanchorwitnessintentv2.NewCreatorV2(directStore)
	if err != nil {
		t.Fatal(err)
	}
	recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer recoveryCancel()
	recovered := directCreator.Create(recoveryCtx, fixture.spec)
	requireStatusV2(t, recovered, finalityanchorwitnessintentv2.CreationExistingResolveOnlyV2)
	requireNoPermitV2(t, recovered)
	intent, err := recovered.IntentV2()
	if err != nil {
		t.Fatal(err)
	}
	recoveredRaw, err := intent.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(recoveredRaw, storedRaw) {
		t.Fatal("fresh direct recovery did not return byte-exact stored intent")
	}
	requireDurableCountV2(t, environment, 1)
	if _, permitErr := unknown.DispatchPermitV2(); !errors.Is(permitErr, finalityanchorwitnessintentv2.ErrPermitInvalidV2) {
		t.Fatalf("unknown outcome later exposed a permit: %v", permitErr)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_EXISTING_ONLY_OK|1")
}

func TestRealUnknownRollbackAllowsOneFreshKnownNewV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_CASE") != "unknown-rollback" {
		t.Skip("COMMIT-attempt rollback case is run only behind the one-shot wire proxy")
	}
	adminDSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_ADMIN_DSN")
	proxyDSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_PROXY_CREATOR_DSN")
	directDSN := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_CREATOR_A_DSN")
	proxyHost := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_HOST")
	if adminDSN == "" || proxyDSN == "" || directDSN == "" || proxyHost == "" {
		t.Fatal("unknown-rollback DSNs and proxy host are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	open := func(dsn string, expectedHost string) *pgxpool.Pool {
		config, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if expectedHost != "" && config.ConnConfig.Host != expectedHost {
			t.Fatalf("DSN host=%q expected=%q", config.ConnConfig.Host, expectedHost)
		}
		config.MaxConns = 1
		config.MinConns = 0
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	admin := open(adminDSN, "")
	direct := open(directDSN, "")
	proxy := open(proxyDSN, proxyHost)
	if direct.Config().ConnConfig.Host == proxyHost {
		t.Fatal("fresh rollback recovery must bypass the acknowledgement-suppression proxy")
	}
	environment := environmentV2{admin: admin}
	resetCandidateV2(t, environment)
	fixture := newSpecFixtureV2(
		t, "principal.candidate", "intent.unknown-rollback", digestV2("effect.unknown-rollback"),
		"idem.unknown-rollback", "request.unknown-rollback",
	)
	provisionEffectV2(t, environment, fixture)
	proxyStore, err := finalityanchorwitnessintentpgv2.New(proxy, finalityanchorwitnessintentpgv2.ConfigV2{
		PrincipalID: fixture.view.PrincipalID, Mode: finalityanchorwitnessintentpgv2.ModeCreatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyCreator, err := finalityanchorwitnessintentv2.NewCreatorV2(proxyStore)
	if err != nil {
		t.Fatal(err)
	}
	unknown := proxyCreator.Create(ctx, fixture.spec)
	requireStatusV2(t, unknown, finalityanchorwitnessintentv2.CreationUnknownV2)
	requireNoPermitV2(t, unknown)
	requireDurableCountV2(t, environment, 0)

	if _, err := admin.Exec(ctx,
		"delete from "+integrationSchemaV2+".commit_rollback_faults_v2 where intent_id=$1",
		fixture.view.IntentID,
	); err != nil {
		t.Fatal(err)
	}
	directStore, err := finalityanchorwitnessintentpgv2.New(direct, finalityanchorwitnessintentpgv2.ConfigV2{
		PrincipalID: fixture.view.PrincipalID, Mode: finalityanchorwitnessintentpgv2.ModeCreatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	directCreator, err := finalityanchorwitnessintentv2.NewCreatorV2(directStore)
	if err != nil {
		t.Fatal(err)
	}
	recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer recoveryCancel()
	knownNew := directCreator.Create(recoveryCtx, fixture.spec)
	requireStatusV2(t, knownNew, finalityanchorwitnessintentv2.CreationKnownNewDispatchPermitV2)
	permit, err := knownNew.DispatchPermitV2()
	if err != nil || permit.ConsumeV2() != nil {
		t.Fatalf("fresh known-new permit failed: %v", err)
	}
	third := directCreator.Create(recoveryCtx, fixture.spec)
	requireStatusV2(t, third, finalityanchorwitnessintentv2.CreationExistingResolveOnlyV2)
	requireNoPermitV2(t, third)
	requireDurableCountV2(t, environment, 1)
	t.Log("FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_UNKNOWN_ROLLBACK_FRESH_NEW_OK|1")
}
