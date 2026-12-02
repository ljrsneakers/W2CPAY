#!/usr/bin/env bash
set -Eeuo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
restore="$repo/deploy/scripts/restore.sh"
promote="$repo/deploy/scripts/promote-restore.sh"
compose="$repo/docker-compose.yml"
fail(){ echo "010_v46_restore_candidate_ordering.sh: FAIL: $*" >&2; exit 1; }
line(){ grep -nF -- "$2" "$1" | head -1 | cut -d: -f1; }

restore_write="$(line "$restore" 'restore-tool')"
pre_marker_isolation="$(line "$restore" 'prepare-restore-isolation.sh')"
migrate="$(grep -nE 'restore-migrate up-to 54$' "$restore" | head -1 | cut -d: -f1)"
marker="$(line "$restore" 'restore-candidate-marker mark-v2 --execute')"
[[ -n "$restore_write" && -n "$pre_marker_isolation" && -n "$migrate" && -n "$marker" && "$restore_write" -lt "$pre_marker_isolation" && "$pre_marker_isolation" -lt "$migrate" && "$migrate" -lt "$marker" ]] || fail 'restore -> duty-only isolation -> clean migration -> marker ordering is not fixed'
grep -Fq 'if [[ "$target_database" != "$primary_database" ]]' "$restore" || fail 'pre-marker isolation is not explicitly forbidden on primary'
isolation="$repo/deploy/postgres/prepare-restore-isolation.sh"
grep -Fq 'w2cpay_table_owner' "$isolation" || fail 'pre-marker isolation omits migration owner capability'
for duty in marker verifier approver exporter drill_exporter; do grep -Fq "w2cpay_restore_$duty" "$isolation" || fail "pre-marker isolation omits $duty capability"; done
if grep -Eq 'w2cpay_(api|auth|worker|watcher|rate_ingestor|matcher|reconciler)(_login)?' "$isolation"; then fail 'pre-marker isolation admits a runtime capability'; fi
grep -Fq -- '--expected-database "$target_database"' "$restore" || fail 'marker DSN is not bound to target database'
grep -Fq 'verified_backup_id="$W2CPAY_RESTORE_VERIFIED_BACKUP_ID"' "$restore" || fail 'marker backup identity is not derived from signed metadata'
if grep -Fq 'W2CPAY_RESTORE_BACKUP_ID' "$restore" || grep -Fq 'W2CPAY_RESTORE_BACKUP_COMPLETED_AT' "$restore"; then fail 'unsigned environment can override backup identity/time'; fi
grep -Fq 'restore_exit_guard' "$restore" && grep -Fq 're-isolating target database' "$restore" || fail 'marker failure does not retain isolation'
grep -Fq 'stage-v2 --execute' "$restore" && grep -Fq -- '--limit 1' "$restore" || fail 'V2 domains are not staged one domain per transaction'
grep -Fq 'build-v2 --execute' "$restore" && grep -Fq 'W2CPAY_RESTORE_MAX_BUILD_CYCLES' "$restore" || fail 'V2 chunk build is not explicitly bounded'
grep -Fq 'finalize-v2 --execute' "$restore" || fail 'V2 root finalization is missing'
if grep -Eq 'UPDATE[[:space:]]+infra\.runtime_disposition|provision-runtime-logins| up -d | start ' "$restore"; then fail 'restore directly changes disposition, provisions broad runtime, or starts services'; fi

verify="$(line "$promote" 'restore-candidate-verifier verify-v2 --execute')"
approve="$(line "$promote" 'restore-candidate-approver approve-v2 --execute')"
exporter="$(line "$promote" 'restore-release-exporter status-v2')"
final_isolation="$(grep -nF 'isolate_target' "$promote" | tail -1 | cut -d: -f1)"
[[ -n "$verify" && -n "$approve" && -n "$exporter" && -n "$final_isolation" && "$verify" -lt "$approve" && "$approve" -lt "$exporter" && "$exporter" -lt "$final_isolation" ]] || fail 'verify -> approve -> summary -> isolation ordering is not fixed'
[[ "$(grep -Fc -- '--expected-database "$target_database"' "$promote")" -eq 3 ]] || fail 'a promotion DSN is not bound to target database'
grep -Fq '.schema_version==54' "$promote" || fail 'promotion does not require clean schema 54'
grep -Fq '.staged_domains==34' "$promote" || fail 'promotion does not require all 34 schema-54 domains'
grep -Fq '.approval_generation==.generation' "$promote" || fail 'promotion does not bind approval to the current generation'
grep -Fq '.purpose=="PRODUCTION_RESTORE"' "$promote" || fail 'promotion does not require a production restore manifest'
if grep -Eq 'UPDATE[[:space:]]+infra\.runtime_disposition|provision-runtime-logins| up -d | start ' "$promote"; then fail 'promotion directly changes disposition, opens broad runtime, or starts services'; fi

for pair in \
  'restore-candidate-marker restore_marker_dsn' \
  'restore-candidate-verifier restore_verifier_dsn' \
  'restore-candidate-approver restore_approver_dsn' \
  'restore-release-exporter restore_exporter_dsn'; do
  service="${pair%% *}"; secret="${pair#* }"
  block="$(awk -v s="  $service:" '$0==s{p=1;next} p&&/^  [a-zA-Z0-9_-]+:/{exit} p{print}' "$compose")"
  grep -Fq "$secret" <<<"$block" || fail "$service does not use its dedicated DSN"
done
[[ "$(grep -Eo '/run/w2cpay-secrets/restore_(marker|verifier|approver|exporter)_dsn' "$compose" | sort -u | wc -l)" -eq 4 ]] || fail 'restore duties reuse a DSN target'
echo '010_v46_restore_candidate_ordering.sh: PASS'
