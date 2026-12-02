#!/usr/bin/env bash
set -Eeuo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
gate="$repo/deploy/scripts/production-release-gate.sh"
update="$repo/deploy/scripts/update.sh"
dockerignore="$repo/.dockerignore"
fail(){ echo "008_v46_production_release_gate.sh: FAIL: $*" >&2; exit 1; }

grep -Fq 'DRY_RUN must remain 1' "$gate" || fail 'gate is not forced read-only'
grep -Fq 'migrations_tree_sha256' "$gate" || fail 'migration bytes are not frozen'
grep -Fq 'compose target does not reference approved digest' "$gate" || fail 'approved image digests are not bound to Compose'
grep -Fq 'production releases require pull mode' "$gate" || fail 'mutable production build mode is accepted'
grep -Fq 'evidence file is not root-owned' "$gate" || fail 'operator evidence ownership is not enforced'
grep -Fq 'freeze_and_verify' "$gate" || fail 'evidence is not frozen before parsing'
grep -Fq 'openssl dgst -sha256 -verify' "$gate" || fail 'detached evidence signatures are absent'
grep -Fq 'evidence public key does not match pinned digest' "$gate" || fail 'signing key is replaceable'
grep -Fq 'backup/restore drill is stale or future-dated' "$gate" || fail 'restore drill freshness is absent'
grep -Fq 'provider-acceptance-preflight.sh' "$gate" || fail 'signed external provider acceptance and live activation are absent'
grep -Fq "restore_release_summary_v1" "$gate" || fail 'global restore/release summary is absent'
grep -Fq 'result_unassessed_revocations' "$gate" || fail 'old revoked activations can be omitted'
grep -Fq 'result_unresolved_activation_impacts' "$gate" || fail 'pending containment is absent'
grep -Fq 'allow_initial_live' "$gate" || fail 'initial LIVE exception is not explicit signed policy'
grep -Fq 'approved_restore_run_id' "$gate" || fail 'signed release does not bind a V2 production restore run'
grep -Fq 'restore_manifest_v2_status_v1' "$gate" || fail 'V2 production restore status is not checked'
grep -Fq 'v2_approval_generation" == "$generation' "$gate" || fail 'stale V2 approval generation can pass'
grep -Fq 'result_schema_dirty' "$gate" || fail 'dirty migration state can pass'
if grep -Fq "production_activation_impact_status_v1" "$gate"; then fail 'gate only checks the current activation'; fi
for runtime in api worker watcher rate-ingestor matcher reconciler postgres redis; do
  grep -Fq "for service in api worker watcher rate-ingestor matcher reconciler postgres redis" "$gate" || fail "runtime health set incomplete: $runtime"
done
grep -Fq -- '--network none --read-only --cap-drop ALL' "$gate" || fail 'rollback compatibility probe is not isolated'
grep -Fq '/app/release-compatibility.env' "$gate" || fail 'image schema compatibility declaration is absent'
grep -Fq 'migration_44_sha256' "$gate" && grep -Fq 'migration_45_sha256' "$gate" && grep -Fq 'migration_46_sha256' "$gate" || fail 'critical migration bytes are not checked'
grep -Fq 'migration_47_sha256' "$gate" || fail 'V47 migration bytes are not checked'
grep -Fq 'migration_48_sha256' "$gate" || fail 'V48 migration bytes are not checked'
grep -Fq 'migration_49_sha256' "$gate" || fail 'V49 migration bytes are not checked'
grep -Fq 'migration_50_sha256' "$gate" || fail 'V50 migration bytes are not checked'
grep -Fq 'migration_51_sha256' "$gate" || fail 'V51 migration bytes are not checked'
grep -Fq 'migration_52_sha256' "$gate" || fail 'V52 migration bytes are not checked'
grep -Fq 'migration_53_sha256' "$gate" || fail 'V53 migration bytes are not checked'
grep -Fq 'migration_54_sha256' "$gate" || fail 'V54 migration bytes are not checked'
grep -Fq 'schema_lease_abi' "$gate" || fail 'release images do not bind the long-lived schema lease ABI'
grep -Fq '/app/restore-candidate' "$gate" || fail 'V46 restore-candidate runtime is not required'
grep -Fq "printf 'release_image_digest=%s;admin_web_image_digest=%s;checkout_web_image_digest=%s;nginx_image_digest=%s;rollback_image_digest=%s;migrations_tree_sha256=%s\\n'" "$gate" || fail 'gate does not return all four release images plus rollback/tree in one canonical ABI'
if grep -Fq 'production release gate: PASS' "$gate"; then fail 'human gate output can contaminate the machine result'; fi
gate_line="$(grep -n 'production-release-gate.sh' "$update" | head -1 | cut -d: -f1)"
build_line="$(grep -n 'release_compose build' "$update" | head -1 | cut -d: -f1)"
stop_line="$(grep -n 'release_compose stop --timeout 30 api worker rate-ingestor watcher matcher reconciler' "$update" | tail -1 | cut -d: -f1)"
[[ -n "$gate_line" && -n "$build_line" && -n "$stop_line" && "$gate_line" -lt "$build_line" && "$gate_line" -lt "$stop_line" ]] || fail 'production gate does not precede mutation'
grep -Fq 'production | staging)' "$update" || fail 'production and staging do not force release admission'
grep -Fq 'run_release_gate=1' "$update" || fail 'mandatory environments can disable release admission'
grep -Fq 'W2CPAY_UPDATE_MODE="$update_mode"' "$update" || fail 'gate and updater can disagree about mutable build mode'
grep -Fq 'approved-rollback-image.env' "$update" || fail 'approved rollback digest is not persisted'
grep -Fq 'format=w2cpay-approved-rollback-v2' "$update" || fail 'rollback authority is not target-bound V2 state'
grep -Fq 'W2CPAY_RELEASE_AUTHORITY_ID="$release_authority_id"' "$update" || fail 'release containers are not bound to a fresh local generation authority'
grep -Fq 'freeze_update_environment' "$update" || fail 'complete update environment is not frozen under the deployment lock'
grep -Fq 'mktemp "$update_lock_dir/frozen-env.' "$update" || fail 'environment snapshot is not created inside the owned update lock'
grep -Fq 'chmod 0600 "$frozen_env_file"' "$update" || fail 'environment snapshot is not private'
grep -Fq 'Frozen update environment is not a safe mode-0600 ordinary file' "$update" || fail 'post-copy snapshot type/mode is not verified'
grep -Fq 'Update environment must be a readable ordinary file, not a symlink' "$update" || fail 'source environment symlinks are accepted'
grep -Fq 'Update environment must not be group- or world-writable' "$update" || fail 'writable source environments are accepted'
grep -Fq 'env_file="$frozen_env_file"' "$update" || fail 'config resolution is not switched to the frozen environment'
grep -Fq 'compose=(docker compose --file "$repo_dir/docker-compose.yml" --env-file "$env_file")' "$update" || fail 'Compose is not bound to the frozen environment path'
grep -Fq 'W2CPAY_ENV_FILE="$env_file"' "$update" || fail 'release gate is not bound to the frozen environment path'
grep -Fq 'rm -f -- "$frozen_env_file"' "$update" || fail 'environment snapshot has no owned exit cleanup'
freeze_line="$(grep -n '^freeze_update_environment$' "$update" | head -1 | cut -d: -f1 || true)"
environment_line="$(grep -n '^effective_environment=' "$update" | head -1 | cut -d: -f1 || true)"
secret_line="$(grep -n '^for matcher_secret in' "$update" | head -1 | cut -d: -f1 || true)"
docker_config_line="$(grep -n '^"${compose\[@\]}" config --quiet$' "$update" | head -1 | cut -d: -f1 || true)"
[[ -n "$freeze_line" && -n "$environment_line" && -n "$secret_line" && -n "$docker_config_line" &&
   "$freeze_line" -lt "$environment_line" && "$freeze_line" -lt "$secret_line" &&
   "$freeze_line" -lt "$docker_config_line" ]] || fail 'environment is not frozen before policy, secret, and Docker checks'
grep -Fq 'admin_web_image_digest=(sha256:[0-9a-f]{64})' "$update" || fail 'update does not parse the canonical admin-web digest'
grep -Fq 'checkout_web_image_digest=(sha256:[0-9a-f]{64})' "$update" || fail 'update does not parse the canonical checkout-web digest'
grep -Fq 'nginx_image_digest=(sha256:[0-9a-f]{64})' "$update" || fail 'update does not parse the canonical nginx digest'
for frozen_variable in W2CPAY_IMAGE W2CPAY_ADMIN_WEB_IMAGE W2CPAY_CHECKOUT_WEB_IMAGE W2CPAY_NGINX_IMAGE; do
  grep -Fq "$frozen_variable=" "$update" || fail "approved $frozen_variable is not frozen for post-gate Compose calls"
done
grep -Fq 'api worker watcher rate-ingestor matcher reconciler admin-web checkout-web nginx' "$update" || fail 'post-create release image/generation verification omits a release container'
grep -Fq '{{.Image}}' "$update" || fail 'created containers are not checked against approved image IDs'
grep -Fq 'com.w2cpay.release-authority-id' "$update" || fail 'created containers are not checked against the fresh release generation'
grep -Fq 'release_compose run --rm --no-deps migrate quiesce-admin-auth' "$update" || fail 'migration coordination may start dependency containers'
grep -Fq 'release_compose run --rm --no-deps migrate quiesce-chain-watcher' "$update" || fail 'chain quiescence may start dependency containers'
grep -Fq 'release_compose run --rm --no-deps migrate up-to 54' "$update" || fail 'migration may start dependency containers'
grep -Fq 'release_compose up -d --no-build --no-deps --remove-orphans' "$update" || fail 'final release create can coordinate infrastructure dependencies'
grep -Fq 'api worker rate-ingestor watcher matcher reconciler admin-web checkout-web nginx' "$update" || fail 'final no-deps create is not fixed to nine release services'
grep -Fxq 'deploy/state/*' "$dockerignore" || fail 'ephemeral deployment state can enter the Docker build context'
if grep -Fq 'previous-app-image-id' "$update"; then fail 'arbitrary previous container image is still treated as approved rollback'; fi
rollback="$repo/deploy/scripts/rollback.sh"
grep -Fq 'migrate lease-version 54' "$rollback" || fail 'rollback does not hold the exact live Schema54 lease'
grep -Fq "'{\"dirty\":false,\"lease\":true,\"version\":54}'" "$rollback" || fail 'rollback lease readiness is not canonical'
grep -Fq '.update.lock' "$rollback" || fail 'update and rollback do not share one deployment lock'
grep -Fq "docker inspect --format '{{.Image}}'" "$rollback" || fail 'rollback authority is not bound to current release containers'
grep -Fq 'com.w2cpay.release-authority-id' "$rollback" || fail 'rollback authority is replayable across identical-image release generations'
grep -Fq 'mv -- "$state_file" "$in_progress_state_file"' "$rollback" || fail 'rollback authority is not consumed before mutation'
grep -Fq 'migration_${version}_sha256' "$rollback" || fail 'rollback does not recheck migration hashes'
grep -Fq 'migrations_tree_sha256' "$rollback" || fail 'rollback does not recheck migration tree'
grep -Fq 'W2CPAY_IMAGE="$approved_image"' "$rollback" || fail 'rollback service creation uses a mutable image alias'
echo '008_v46_production_release_gate.sh: PASS'
