package finalityanchorwitnessrestorecontrollerpgv2

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

const rotateControllerKeySQLV2 = `select w2cpay_finality_anchor_witness_restore_v2.rotate_controller_key_v2(
$1,$2,$3,$4,$5,$6,$7,$8)`

type ControllerKeyRotationV2 struct {
	ExpectedGeneration uint64
	ExpectedKeyID      string
	ExpectedPublicKey  ed25519.PublicKey
	NewGeneration      uint64
	NewKeyID           string
	NewPublicKey       ed25519.PublicKey
}

type ControllerKeyRotationOutcomeV2 struct {
	DeploymentRootID string
	PrincipalID      string
	KeyGeneration    uint64
	ControllerKeyID  string
}

type KeyRotatorV2 struct {
	pool       *pgxpool.Pool
	deployment string
	principal  string
}

func NewKeyRotatorV2(pool *pgxpool.Pool, config ConfigV2) (*KeyRotatorV2, error) {
	if pool == nil || !identifierV2.MatchString(config.DeploymentRootID) || !identifierV2.MatchString(config.PrincipalID) {
		return nil, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}
	return &KeyRotatorV2{pool: pool, deployment: config.DeploymentRootID, principal: config.PrincipalID}, nil
}

func (rotator *KeyRotatorV2) RotateV2(ctx context.Context, request ControllerKeyRotationV2) (ControllerKeyRotationOutcomeV2, error) {
	if rotator == nil || rotator.pool == nil || ctx == nil || request.ExpectedGeneration == 0 ||
		request.NewGeneration <= request.ExpectedGeneration || request.NewGeneration > uint64(^uint64(0)>>1) ||
		request.ExpectedGeneration > uint64(^uint64(0)>>1) || !identifierV2.MatchString(request.ExpectedKeyID) ||
		!identifierV2.MatchString(request.NewKeyID) || len(request.ExpectedPublicKey) != ed25519.PublicKeySize ||
		len(request.NewPublicKey) != ed25519.PublicKeySize {
		return ControllerKeyRotationOutcomeV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}
	tx, err := rotator.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return ControllerKeyRotationOutcomeV2{}, classifyBeforeCommitV2(err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanupCtx)
		}
	}()
	if _, err = tx.Exec(ctx, `select set_config('synchronous_commit','on',true),set_config('statement_timeout','8s',true),set_config('lock_timeout','4s',true)`); err != nil {
		return ControllerKeyRotationOutcomeV2{}, classifyBeforeCommitV2(err)
	}
	var accepted bool
	err = tx.QueryRow(ctx, rotateControllerKeySQLV2,
		rotator.deployment, rotator.principal, int64(request.ExpectedGeneration), request.ExpectedKeyID,
		append([]byte(nil), request.ExpectedPublicKey...), int64(request.NewGeneration), request.NewKeyID,
		append([]byte(nil), request.NewPublicKey...),
	).Scan(&accepted)
	if err != nil {
		return ControllerKeyRotationOutcomeV2{}, classifyBeforeCommitV2(err)
	}
	if !accepted {
		return ControllerKeyRotationOutcomeV2{}, finalityanchorwitnessrestorev2.ErrControllerStoreV2
	}
	if err = tx.Commit(ctx); err != nil {
		closed = true
		return ControllerKeyRotationOutcomeV2{}, finalityanchorwitnessrestorev2.ErrControllerCommitUnknownV2
	}
	closed = true
	return ControllerKeyRotationOutcomeV2{
		DeploymentRootID: rotator.deployment, PrincipalID: rotator.principal,
		KeyGeneration: request.NewGeneration, ControllerKeyID: request.NewKeyID,
	}, nil
}
