#!/usr/bin/env bash
set -euo pipefail

: "${W2CPAY_DB_HOST:=127.0.0.1}"
: "${W2CPAY_DB_PORT:=5432}"
: "${W2CPAY_DB_NAME:=w2cpay}"
: "${W2CPAY_DB_API_PASSWORD:?W2CPAY_DB_API_PASSWORD is required}"
: "${W2CPAY_DB_AUTH_PASSWORD:?W2CPAY_DB_AUTH_PASSWORD is required}"
: "${W2CPAY_DB_BOOTSTRAP_PASSWORD:?W2CPAY_DB_BOOTSTRAP_PASSWORD is required}"
: "${W2CPAY_DB_WATCHER_PASSWORD:?W2CPAY_DB_WATCHER_PASSWORD is required}"
: "${W2CPAY_DB_WORKER_PASSWORD:?W2CPAY_DB_WORKER_PASSWORD is required}"
: "${W2CPAY_DB_MATCHER_PASSWORD:?W2CPAY_DB_MATCHER_PASSWORD is required}"
: "${W2CPAY_DB_RECONCILER_PASSWORD:?W2CPAY_DB_RECONCILER_PASSWORD is required}"

assert_update_denied() {
    local role_name="$1"
    local password="$2"
    local statement="$3"
    local output_file
    output_file="$(mktemp)"

    if PGPASSWORD="$password" psql \
        -X \
        -h "$W2CPAY_DB_HOST" \
        -p "$W2CPAY_DB_PORT" \
        -U "$role_name" \
        -d "$W2CPAY_DB_NAME" \
        -v ON_ERROR_STOP=1 \
        -c "$statement" >"$output_file" 2>&1
    then
        rm -f "$output_file"
        echo "SECURITY TEST FAILED: $role_name protected UPDATE succeeded" >&2
        return 1
    fi

    if ! grep -qi "permission denied" "$output_file"; then
        cat "$output_file" >&2
        rm -f "$output_file"
        echo "SECURITY TEST FAILED: $role_name failed for an unexpected reason" >&2
        return 1
    fi

    rm -f "$output_file"
    echo "DENIED as expected: $role_name"
}

assert_update_denied \
    w2cpay_api_login \
    "$W2CPAY_DB_API_PASSWORD" \
    "UPDATE payments.invoices SET status = 'PAID';"

assert_update_denied \
    w2cpay_api_login \
    "$W2CPAY_DB_API_PASSWORD" \
    "SELECT * FROM auth.complete_admin_login_mfa_preauth(decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), 1, '192.0.2.1', '00000000-0000-7000-8000-000000000101', '00000000-0000-7000-8000-000000000102', '00000000-0000-7000-8000-000000000103', decode(repeat('03', 32), 'hex'), NULL, decode(repeat('04', 32), 'hex'), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '30 minutes');"

assert_update_denied \
    w2cpay_api_login \
    "$W2CPAY_DB_API_PASSWORD" \
    "SELECT * FROM auth.rotate_admin_refresh_token(decode(repeat('01', 32), 'hex'), '00000000-0000-7000-8000-000000000104', decode(repeat('03', 32), 'hex'), clock_timestamp() + interval '1 hour', '192.0.2.1', decode(repeat('04', 32), 'hex'));"

assert_update_denied \
    w2cpay_api_login \
    "$W2CPAY_DB_API_PASSWORD" \
    "SELECT * FROM auth.revoke_admin_session_by_refresh_hash(decode(repeat('01', 32), 'hex'), '192.0.2.1', decode(repeat('04', 32), 'hex'));"

assert_update_denied \
    w2cpay_api_login \
    "$W2CPAY_DB_API_PASSWORD" \
    "SELECT * FROM auth.load_initial_super_admin_totp_enrollment();"

assert_update_denied \
    w2cpay_api_login \
    "$W2CPAY_DB_API_PASSWORD" \
    "SELECT * FROM auth.activate_initial_super_admin_totp('00000000-0000-7000-8000-000000000105', 1, decode(repeat('05', 36), 'hex'), decode(repeat('06', 12), 'hex'), 1, floor(extract(epoch FROM statement_timestamp()) / 30)::bigint);"

assert_update_denied \
    w2cpay_auth_login \
    "$W2CPAY_DB_AUTH_PASSWORD" \
    "UPDATE auth.users SET status = 'DISABLED';"

assert_update_denied \
    w2cpay_auth_login \
    "$W2CPAY_DB_AUTH_PASSWORD" \
    "SELECT * FROM auth.rotate_auth_refresh_token('00000000-0000-7000-8000-000000000101', '00000000-0000-7000-8000-000000000102', decode(repeat('01', 32), 'hex'), '00000000-0000-7000-8000-000000000104', decode(repeat('03', 32), 'hex'), clock_timestamp() + interval '1 hour', '192.0.2.1', decode(repeat('04', 32), 'hex'));"

assert_update_denied \
    w2cpay_auth_login \
    "$W2CPAY_DB_AUTH_PASSWORD" \
    "SELECT * FROM auth.revoke_auth_session('00000000-0000-7000-8000-000000000101', '00000000-0000-7000-8000-000000000102', '00000000-0000-7000-8000-000000000103', 'LOGOUT', '192.0.2.1', decode(repeat('04', 32), 'hex'));"

assert_update_denied \
    w2cpay_auth_login \
    "$W2CPAY_DB_AUTH_PASSWORD" \
    "SELECT * FROM auth.load_initial_super_admin_totp_enrollment();"

assert_update_denied \
    w2cpay_auth_login \
    "$W2CPAY_DB_AUTH_PASSWORD" \
    "SELECT * FROM auth.activate_initial_super_admin_totp('00000000-0000-7000-8000-000000000105', 1, decode(repeat('05', 36), 'hex'), decode(repeat('06', 12), 'hex'), 1, floor(extract(epoch FROM statement_timestamp()) / 30)::bigint);"

assert_update_denied \
    w2cpay_bootstrap_login \
    "$W2CPAY_DB_BOOTSTRAP_PASSWORD" \
    "SELECT 1 FROM auth.initial_admin_mfa_enrollments;"

assert_update_denied \
    w2cpay_watcher_login \
    "$W2CPAY_DB_WATCHER_PASSWORD" \
    "UPDATE payments.invoices SET received_amount_atomic = 1;"

assert_update_denied \
    w2cpay_worker_login \
    "$W2CPAY_DB_WORKER_PASSWORD" \
    "UPDATE payments.invoices SET invoice_version = invoice_version + 1;"

assert_update_denied \
    w2cpay_matcher_login \
    "$W2CPAY_DB_MATCHER_PASSWORD" \
    "UPDATE payments.invoices SET status = 'PAID';"

assert_update_denied \
    w2cpay_reconciler_login \
    "$W2CPAY_DB_RECONCILER_PASSWORD" \
    "UPDATE payments.invoices SET status = 'MANUAL_REVIEW';"

assert_update_denied \
    w2cpay_watcher_login \
    "$W2CPAY_DB_WATCHER_PASSWORD" \
    "SELECT * FROM chain.process_pending_finality_for_matcher_v1(1);"

auth_probe="$(
    PGPASSWORD="$W2CPAY_DB_AUTH_PASSWORD" psql \
        -X -Atq \
        -h "$W2CPAY_DB_HOST" \
        -p "$W2CPAY_DB_PORT" \
        -U w2cpay_auth_login \
        -d "$W2CPAY_DB_NAME" \
        -v ON_ERROR_STOP=1 \
        -c "SELECT session_user::text || '|' || result_status FROM auth.load_admin_login_mfa_preauth(decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), '192.0.2.1');"
)"
if [[ "$auth_probe" != "w2cpay_auth_login|CHALLENGE_NOT_FOUND" ]]; then
    echo "SECURITY TEST FAILED: dedicated Auth LOGIN probe was unexpected" >&2
    exit 1
fi

refresh_probe="$(
    PGPASSWORD="$W2CPAY_DB_AUTH_PASSWORD" psql \
        -X -Atq \
        -h "$W2CPAY_DB_HOST" \
        -p "$W2CPAY_DB_PORT" \
        -U w2cpay_auth_login \
        -d "$W2CPAY_DB_NAME" \
        -v ON_ERROR_STOP=1 \
        -c "SELECT session_user::text || '|' || result_status FROM auth.rotate_admin_refresh_token(decode(repeat('01', 32), 'hex'), '00000000-0000-7000-8000-000000000104', decode(repeat('03', 32), 'hex'), clock_timestamp() + interval '1 hour', '192.0.2.1', decode(repeat('04', 32), 'hex'));"
)"
if [[ "$refresh_probe" != "w2cpay_auth_login|TOKEN_NOT_FOUND" ]]; then
    echo "SECURITY TEST FAILED: hash-only refresh LOGIN probe was unexpected" >&2
    exit 1
fi

logout_probe="$(
    PGPASSWORD="$W2CPAY_DB_AUTH_PASSWORD" psql \
        -X -Atq \
        -h "$W2CPAY_DB_HOST" \
        -p "$W2CPAY_DB_PORT" \
        -U w2cpay_auth_login \
        -d "$W2CPAY_DB_NAME" \
        -v ON_ERROR_STOP=1 \
        -c "SELECT session_user::text || '|' || result_status FROM auth.revoke_admin_session_by_refresh_hash(decode(repeat('01', 32), 'hex'), '192.0.2.1', decode(repeat('04', 32), 'hex'));"
)"
if [[ "$logout_probe" != "w2cpay_auth_login|TOKEN_NOT_FOUND" ]]; then
    echo "SECURITY TEST FAILED: hash-only logout LOGIN probe was unexpected" >&2
    exit 1
fi

bootstrap_probe="$(
    PGPASSWORD="$W2CPAY_DB_BOOTSTRAP_PASSWORD" psql \
        -X -Atq \
        -h "$W2CPAY_DB_HOST" \
        -p "$W2CPAY_DB_PORT" \
        -U w2cpay_bootstrap_login \
        -d "$W2CPAY_DB_NAME" \
        -v ON_ERROR_STOP=1 \
        -c "SELECT session_user::text || '|' || result_status FROM auth.load_initial_super_admin_totp_enrollment();"
)"
case "$bootstrap_probe" in
    w2cpay_bootstrap_login\|INITIAL_ADMIN_UNAVAILABLE|\
    w2cpay_bootstrap_login\|READY|\
    w2cpay_bootstrap_login\|ALREADY_ACTIVATED|\
    w2cpay_bootstrap_login\|ALREADY_ENROLLED|\
    w2cpay_bootstrap_login\|USER_NOT_ACTIVE|\
    w2cpay_bootstrap_login\|BINDING_INVALID)
        ;;
    *)
        echo "SECURITY TEST FAILED: bootstrap LOGIN probe was unexpected" >&2
        exit 1
        ;;
esac

unset bootstrap_probe
echo "003_runtime_login_negative.sh: PASS"
