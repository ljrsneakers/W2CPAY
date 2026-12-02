// Package webhookverifierpg is the EXECUTE-only database adapter for endpoint
// verification jobs. The claim function is introduced by the follow-up
// migration that adds encrypted, durable challenge envelopes and lease fences.
package webhookverifierpg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookchallenge"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookverifier"
)

const claimSQL = `SELECT attempt_id,endpoint_id,endpoint_config_version,url_normalized,url_digest,challenge_digest,challenge_ciphertext,challenge_nonce,challenge_key_version,lease_owner,lease_generation FROM webhook.claim_endpoint_verification_v2($1::uuid,$2::integer)`
const completeSQL = `SELECT webhook.complete_endpoint_verification_v2($1::uuid,$2::uuid,$3::bigint,$4::uuid,$5::bigint,$6::bytea,$7::bytea,$8::bytea,$9::inet,$10::inet)`
const failSQL = `SELECT webhook.fail_endpoint_verification_v2($1::uuid,$2::uuid,$3::bigint,$4::uuid,$5::bigint,$6::varchar)`

type ChallengeOpener interface {
	Open(ciphertext, nonce []byte, binding webhookchallenge.Binding) ([]byte, error)
}
type rowScanner interface{ Scan(...any) error }
type queryer interface {
	QueryRow(context.Context, string, ...any) rowScanner
}
type poolQueryer struct{ pool *pgxpool.Pool }

func (p poolQueryer) QueryRow(ctx context.Context, q string, a ...any) rowScanner {
	return p.pool.QueryRow(ctx, q, a...)
}

type Repository struct {
	q      queryer
	opener ChallengeOpener
}

func New(pool *pgxpool.Pool, opener ChallengeOpener) (*Repository, error) {
	if pool == nil || opener == nil {
		return nil, errors.New("verification repository dependency unavailable")
	}
	return &Repository{q: poolQueryer{pool}, opener: opener}, nil
}

func (r *Repository) Claim(ctx context.Context, owner string, lease time.Duration) (*webhookverifier.Attempt, error) {
	if r == nil || r.q == nil || r.opener == nil || owner == "" || lease < time.Second || lease > time.Minute {
		return nil, errors.New("invalid verification claim")
	}
	var a webhookverifier.Attempt
	var ud, cd, cipher, nonce []byte
	var kv uint32
	err := r.q.QueryRow(ctx, claimSQL, owner, int(lease/time.Second)).Scan(&a.ID, &a.EndpointID, &a.EndpointConfigVersion, &a.URL, &ud, &cd, &cipher, &nonce, &kv, &a.LeaseOwner, &a.LeaseGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, webhookverifier.ErrNoAttempt
	}
	if err != nil {
		return nil, fmt.Errorf("claim endpoint verification: %w", err)
	}
	if len(ud) != 32 || len(cd) != 32 {
		return nil, errors.New("invalid verification digest envelope")
	}
	copy(a.URLDigest[:], ud)
	copy(a.ChallengeDigest[:], cd)
	a.Challenge, err = r.opener.Open(cipher, nonce, webhookchallenge.Binding{AttemptID: a.ID, EndpointID: a.EndpointID, EndpointConfigVersion: a.EndpointConfigVersion, KeyVersion: kv})
	if err != nil {
		return nil, fmt.Errorf("open verification challenge: %w", err)
	}
	return &a, nil
}
func (r *Repository) Fail(ctx context.Context, a webhookverifier.Attempt, code string) (bool, error) {
	var ok bool
	err := r.q.QueryRow(ctx, failSQL, a.ID, a.EndpointID, a.EndpointConfigVersion, a.LeaseOwner, a.LeaseGeneration, code).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("fail endpoint verification: %w", err)
	}
	return ok, nil
}

func (r *Repository) Complete(ctx context.Context, e webhookverifier.Evidence) (bool, error) {
	if !e.ResolvedIP.IsValid() || e.ResolvedIP != e.RemoteIP {
		return false, errors.New("invalid verification network evidence")
	}
	var ok bool
	err := r.q.QueryRow(ctx, completeSQL, e.AttemptID, e.EndpointID, e.EndpointConfigVersion, e.LeaseOwner, e.LeaseGeneration, e.URLDigest[:], e.ChallengeDigest[:], e.EvidenceDigest[:], addr(e.ResolvedIP), addr(e.RemoteIP)).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("complete endpoint verification: %w", err)
	}
	return ok, nil
}
func addr(a netip.Addr) string { return a.String() }
