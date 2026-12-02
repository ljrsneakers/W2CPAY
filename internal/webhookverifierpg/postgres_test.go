package webhookverifierpg

import (
	"context"
	"errors"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookchallenge"
	"reflect"
	"testing"
	"time"
)

type fakeRow struct {
	values []any
	err    error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, v := range r.values {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(v))
	}
	return nil
}

type fakeQ struct {
	row   rowScanner
	query string
	args  []any
}

func (q *fakeQ) QueryRow(_ context.Context, s string, a ...any) rowScanner {
	q.query = s
	q.args = a
	return q.row
}

type opener struct {
	plain []byte
	err   error
}

func (o opener) Open([]byte, []byte, webhookchallenge.Binding) ([]byte, error) { return o.plain, o.err }
func TestClaimOpensChallengeEnvelope(t *testing.T) {
	q := &fakeQ{row: fakeRow{values: []any{"a", "e", int64(2), "https://merchant.example/hook", make([]byte, 32), make([]byte, 32), []byte{1}, []byte{2}, uint32(1), "00000000-0000-0000-0000-000000000001", int64(1)}}}
	r := Repository{q: q, opener: opener{plain: []byte("0123456789abcdef")}}
	a, err := r.Claim(context.Background(), "00000000-0000-0000-0000-000000000001", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Challenge) != "0123456789abcdef" {
		t.Fatal("challenge not opened")
	}
	if a.LeaseGeneration != 1 || a.LeaseOwner != "00000000-0000-0000-0000-000000000001" {
		t.Fatal("claim fence missing")
	}
	if q.query != claimSQL {
		t.Fatal("unexpected SQL")
	}
}
func TestClaimRejectsDecryptFailure(t *testing.T) {
	q := &fakeQ{row: fakeRow{values: []any{"a", "e", int64(2), "https://merchant.example/hook", make([]byte, 32), make([]byte, 32), []byte{1}, []byte{2}, uint32(1), "00000000-0000-0000-0000-000000000001", int64(1)}}}
	r := Repository{q: q, opener: opener{err: errors.New("bad key")}}
	if _, err := r.Claim(context.Background(), "owner", 10*time.Second); err == nil {
		t.Fatal("expected error")
	}
}
