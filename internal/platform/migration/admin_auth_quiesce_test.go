package migration

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type adminAuthQuiescenceStoreStub struct {
	disableLoginFunc      func(context.Context, adminAuthLoginRole) error
	terminateBackendsFunc func(context.Context) error
	readStateFunc         func(context.Context) (adminAuthQuiescenceState, error)
	calls                 []string
}

func (store *adminAuthQuiescenceStoreStub) disableLogin(
	ctx context.Context,
	role adminAuthLoginRole,
) error {
	store.calls = append(store.calls, "disable:"+adminAuthRoleTestName(role))
	return store.disableLoginFunc(ctx, role)
}

func (store *adminAuthQuiescenceStoreStub) terminateBackends(
	ctx context.Context,
) error {
	store.calls = append(store.calls, "terminate")
	return store.terminateBackendsFunc(ctx)
}

func (store *adminAuthQuiescenceStoreStub) readState(
	ctx context.Context,
) (adminAuthQuiescenceState, error) {
	store.calls = append(store.calls, "state")
	return store.readStateFunc(ctx)
}

func TestQuiesceAdminAuthDisablesBeforeTerminateAndWaitsForZero(t *testing.T) {
	states := []adminAuthQuiescenceState{
		{rolesDisabled: true, activeBackends: 2},
		{rolesDisabled: true, activeBackends: 1},
		{rolesDisabled: true, activeBackends: 0},
	}
	store := &adminAuthQuiescenceStoreStub{
		disableLoginFunc: func(
			context.Context,
			adminAuthLoginRole,
		) error {
			return nil
		},
		terminateBackendsFunc: func(context.Context) error {
			return nil
		},
		readStateFunc: func(
			context.Context,
		) (adminAuthQuiescenceState, error) {
			if len(states) == 0 {
				t.Fatal("unexpected state read")
			}
			state := states[0]
			states = states[1:]
			return state, nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := quiesceAdminAuth(ctx, store); err != nil {
		t.Fatal(err)
	}

	wantCalls := []string{
		"disable:api",
		"disable:auth",
		"state",
		"terminate",
		"state",
		"state",
	}
	if strings.Join(store.calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("calls = %v; want %v", store.calls, wantCalls)
	}
}

func TestQuiesceAdminAuthFailureRunsIndependentFailClosedEnforcement(
	t *testing.T,
) {
	disabled := map[adminAuthLoginRole]bool{}
	authAttempts := 0
	terminated := false
	store := &adminAuthQuiescenceStoreStub{
		disableLoginFunc: func(
			_ context.Context,
			role adminAuthLoginRole,
		) error {
			if role == adminAuthAuthLoginRole && authAttempts == 0 {
				authAttempts++
				return errors.New(
					"postgres://operator:do-not-log-this@database/w2cpay",
				)
			}
			disabled[role] = true
			return nil
		},
		terminateBackendsFunc: func(context.Context) error {
			terminated = true
			return nil
		},
		readStateFunc: func(
			context.Context,
		) (adminAuthQuiescenceState, error) {
			return adminAuthQuiescenceState{
				rolesDisabled: disabled[adminAuthAPILoginRole] &&
					disabled[adminAuthAuthLoginRole],
				activeBackends: 0,
			}, nil
		},
	}

	err := quiesceAdminAuth(context.Background(), store)
	if !errors.Is(err, ErrAdminAuthQuiescence) {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "do-not-log-this") {
		t.Fatalf("database error leaked through boundary: %v", err)
	}
	if !disabled[adminAuthAPILoginRole] ||
		!disabled[adminAuthAuthLoginRole] ||
		!terminated {
		t.Fatalf(
			"fail-closed state api=%t auth=%t terminated=%t",
			disabled[adminAuthAPILoginRole],
			disabled[adminAuthAuthLoginRole],
			terminated,
		)
	}
	wantPrefix := []string{
		"disable:api",
		"disable:auth",
		"disable:api",
		"disable:auth",
		"terminate",
		"state",
	}
	if strings.Join(store.calls, ",") != strings.Join(wantPrefix, ",") {
		t.Fatalf("fail-closed calls = %v; want %v", store.calls, wantPrefix)
	}
}

func TestQuiesceAdminAuthTerminationFailureDoesNotReenableRoles(t *testing.T) {
	disabled := map[adminAuthLoginRole]bool{}
	terminateAttempts := 0
	store := &adminAuthQuiescenceStoreStub{
		disableLoginFunc: func(
			_ context.Context,
			role adminAuthLoginRole,
		) error {
			disabled[role] = true
			return nil
		},
		terminateBackendsFunc: func(context.Context) error {
			terminateAttempts++
			if terminateAttempts == 1 {
				return errors.New("driver failure with secret material")
			}
			return nil
		},
		readStateFunc: func(
			context.Context,
		) (adminAuthQuiescenceState, error) {
			return adminAuthQuiescenceState{
				rolesDisabled: disabled[adminAuthAPILoginRole] &&
					disabled[adminAuthAuthLoginRole],
				activeBackends: 0,
			}, nil
		},
	}

	err := quiesceAdminAuth(context.Background(), store)
	if !errors.Is(err, ErrAdminAuthQuiescence) ||
		strings.Contains(err.Error(), "secret material") {
		t.Fatalf("unexpected termination error: %v", err)
	}
	if !disabled[adminAuthAPILoginRole] ||
		!disabled[adminAuthAuthLoginRole] ||
		terminateAttempts != 2 {
		t.Fatalf(
			"state api=%t auth=%t terminate_attempts=%d",
			disabled[adminAuthAPILoginRole],
			disabled[adminAuthAuthLoginRole],
			terminateAttempts,
		)
	}
}

func TestRunnerQuiesceAdminAuthRejectsInvalidState(t *testing.T) {
	var runner *Runner
	if err := runner.QuiesceAdminAuth(context.Background()); !errors.Is(
		err,
		ErrInvalidAdminAuthQuiescence,
	) {
		t.Fatalf("nil runner error = %v", err)
	}
	if err := (&Runner{}).QuiesceAdminAuth(nil); !errors.Is(
		err,
		ErrInvalidAdminAuthQuiescence,
	) {
		t.Fatalf("nil context error = %v", err)
	}
}

func adminAuthRoleTestName(role adminAuthLoginRole) string {
	switch role {
	case adminAuthAPILoginRole:
		return "api"
	case adminAuthAuthLoginRole:
		return "auth"
	default:
		return "unknown"
	}
}
