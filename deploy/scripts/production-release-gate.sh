#!/usr/bin/env bash
set -Eeuo pipefail

# Read-only production release admission.  This script never pulls, builds,
# migrates, restarts, tags, restores, or publishes anything.
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$repo_dir/deploy/scripts/evidence-kv-lib.sh"
manifest="${W2CPAY_RELEASE_MANIFEST:-}"
drill="${W2CPAY_RESTORE_DRILL_ATTESTATION:-}"
manifest_signature="${W2CPAY_RELEASE_MANIFEST_SIGNATURE:-}"
drill_signature="${W2CPAY_RESTORE_DRILL_ATTESTATION_SIGNATURE:-}"
evidence_public_key="${W2CPAY_RELEASE_EVIDENCE_PUBLIC_KEY_FILE:-}"
evidence_public_key_sha256="${W2CPAY_RELEASE_EVIDENCE_PUBLIC_KEY_SHA256:-}"
drill_public_key="${W2CPAY_DR_DRILL_SIGNING_PUBLIC_KEY_FILE:-}"
drill_public_key_sha256="${W2CPAY_DR_DRILL_SIGNING_PUBLIC_KEY_SHA256:-}"
activation_export="${W2CPAY_DISCOVERY_DB_ACTIVATION_ATTESTATION_FILE:-}"
activation_service="${W2CPAY_DATABASE_ACTIVATION_VERIFIER_SERVICE_FILE:-}"
provider_manifest_a="${W2CPAY_DISCOVERY_MANIFEST_A_FILE:-}"
provider_manifest_b="${W2CPAY_DISCOVERY_MANIFEST_B_FILE:-}"
provider_dsn_a="${W2CPAY_DATABASE_DISCOVERY_COLLECTOR_A_URL_FILE:-}"
provider_dsn_b="${W2CPAY_DATABASE_DISCOVERY_COLLECTOR_B_URL_FILE:-}"
provider_dsn_aggregator="${W2CPAY_DATABASE_DISCOVERY_AGGREGATOR_URL_FILE:-}"
provider_dsn_promoter="${W2CPAY_DATABASE_DISCOVERY_PROMOTER_URL_FILE:-}"
provider_evidence_a="${W2CPAY_DISCOVERY_INDEPENDENCE_EVIDENCE_A_FILE:-}"
provider_evidence_b="${W2CPAY_DISCOVERY_INDEPENDENCE_EVIDENCE_B_FILE:-}"
provider_report="${W2CPAY_DISCOVERY_ACCEPTANCE_REPORT_FILE:-}"
provider_reviewer_a_pub="${W2CPAY_DISCOVERY_REVIEWER_A_PUBLIC_KEY_FILE:-}"
provider_reviewer_a_sig="${W2CPAY_DISCOVERY_REVIEWER_A_SIGNATURE_FILE:-}"
provider_reviewer_b_pub="${W2CPAY_DISCOVERY_REVIEWER_B_PUBLIC_KEY_FILE:-}"
provider_reviewer_b_sig="${W2CPAY_DISCOVERY_REVIEWER_B_SIGNATURE_FILE:-}"
provider_reviewer_a_pin="${W2CPAY_DISCOVERY_REVIEWER_A_PUBLIC_KEY_SHA256:-}"
provider_reviewer_b_pin="${W2CPAY_DISCOVERY_REVIEWER_B_PUBLIC_KEY_SHA256:-}"
release_summary_service="${W2CPAY_DATABASE_RELEASE_SUMMARY_SERVICE_FILE:-}"
max_drill_age="${W2CPAY_MAX_RESTORE_DRILL_AGE_SECONDS:-604800}"
max_drill_rpo="${W2CPAY_MAX_RESTORE_DRILL_RPO_SECONDS:-86400}"
max_drill_rto="${W2CPAY_MAX_RESTORE_DRILL_RTO_SECONDS:-3600}"
dry_run="${DRY_RUN:-1}"
compose=(docker compose --file "$repo_dir/docker-compose.yml")
[[ -r "${W2CPAY_ENV_FILE:-$repo_dir/.env}" ]] && compose+=(--env-file "${W2CPAY_ENV_FILE:-$repo_dir/.env}")

die(){ echo "production release gate: BLOCKED: $*" >&2; exit 1; }
safe_file(){ local mode; [[ -f "$1" && ! -L "$1" && -r "$1" ]] || die "unsafe or unreadable file: $1"; [[ "$(stat -c '%u' "$1")" == 0 ]] || die "evidence file is not root-owned: $1"; mode="$(stat -c '%a' "$1")"; [[ "$mode" == 400 || "$mode" == 600 ]] || die "evidence file mode must be 0400 or 0600: $1"; }
value(){ w2cpay_evidence_value "$1" "$2"; }
hex64(){ [[ "$1" =~ ^[0-9a-f]{64}$ ]]; }
uuid(){ [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; }
tmp_dir="$(mktemp -d)"; chmod 0700 "$tmp_dir"; trap 'rm -rf -- "$tmp_dir"' EXIT
freeze_and_verify(){
  local source="$1" signature="$2" public_key="$3" destination="$4" fd signature_fd frozen_signature="$4.sig"
  safe_file "$source"; safe_file "$signature"
  exec {fd}<"$source"
  cp -- "/proc/self/fd/$fd" "$destination"
  exec {fd}<&-
  exec {signature_fd}<"$signature"
  cp -- "/proc/self/fd/$signature_fd" "$frozen_signature"
  exec {signature_fd}<&-
  chmod 0400 "$destination"
  chmod 0400 "$frozen_signature"
  openssl dgst -sha256 -verify "$public_key" -signature "$frozen_signature" "$destination" >/dev/null 2>&1 || die "detached evidence signature verification failed"
}
freeze_file(){
  local source="$1" destination="$2" fd
  safe_file "$source"
  exec {fd}<"$source"
  cp -- "/proc/self/fd/$fd" "$destination"
  exec {fd}<&-
  chmod 0400 "$destination"
}

[[ "$dry_run" == 1 ]] || die "gate is intentionally read-only; DRY_RUN must remain 1"
[[ "${W2CPAY_UPDATE_MODE:-pull}" == pull ]] || die "production releases require pull mode and immutable registry images"
[[ "$max_drill_age" =~ ^[1-9][0-9]*$ ]] || die "invalid restore drill freshness policy"
[[ "$max_drill_rpo" =~ ^[1-9][0-9]*$ && "$max_drill_rto" =~ ^[1-9][0-9]*$ ]] || die "invalid restore drill RPO/RTO policy"
freeze_file "$evidence_public_key" "$tmp_dir/release-public-key"
freeze_file "$drill_public_key" "$tmp_dir/drill-public-key"
evidence_public_key="$tmp_dir/release-public-key"; drill_public_key="$tmp_dir/drill-public-key"
hex64 "$evidence_public_key_sha256" || die "pinned evidence public-key digest is invalid"
[[ "$(sha256sum "$evidence_public_key" | awk '{print $1}')" == "$evidence_public_key_sha256" ]] || die "evidence public key does not match pinned digest"
hex64 "$drill_public_key_sha256" || die "pinned drill public-key digest is invalid"
[[ "$(sha256sum "$drill_public_key" | awk '{print $1}')" == "$drill_public_key_sha256" ]] || die "drill public key does not match pinned digest"
[[ "$drill_public_key_sha256" != "$evidence_public_key_sha256" ]] || die "drill and release evidence must use independent signing keys"
freeze_and_verify "$manifest" "$manifest_signature" "$evidence_public_key" "$tmp_dir/release-manifest"
freeze_and_verify "$drill" "$drill_signature" "$drill_public_key" "$tmp_dir/restore-drill"
manifest="$tmp_dir/release-manifest"; drill="$tmp_dir/restore-drill"
release_keys=$'app_image_digest\nadmin_web_image_digest\ncheckout_web_image_digest\nnginx_image_digest\nrollback_image_digest\nmigrations_tree_sha256\nallow_initial_live\napproved_restore_run_id'
drill_v3_keys=$'format\ndrill_run_id\ntarget_database\ncompleted_at_epoch\nresult\nbackup_id\nbackup_completed_at\nbackup_sha256\nmigrations_tree_sha256\nschema_version\nmanifest_root_sha256\ntotal_rows\nexpected_chunks\nbuilt_chunks\nstaged_domains\nremaining_chunks\nmanifest_state\nobserved_rpo_seconds\nobserved_rto_seconds\napproved\nruntime_disposition'
w2cpay_evidence_require_schema "$manifest" "$release_keys" 4096 || die "release manifest is not canonical"
w2cpay_evidence_require_schema "$drill" "$drill_v3_keys" 4096 || die "drill evidence is not canonical V3"
freeze_file "$activation_export" "$tmp_dir/activation-export"
freeze_file "$activation_service" "$tmp_dir/activation-service"
freeze_file "$release_summary_service" "$tmp_dir/release-summary-service"
activation_export="$tmp_dir/activation-export"; activation_service="$tmp_dir/activation-service"; release_summary_service="$tmp_dir/release-summary-service"
grep -Eq '^\[restore-release-exporter\]$' "$release_summary_service" && grep -Eq '^user=w2cpay_restore_exporter_login$' "$release_summary_service" || die "release-summary service uses the wrong service or LOGIN"

app_digest="$(value "$manifest" app_image_digest)"; hex64 "${app_digest#sha256:}" || die "application image digest is not immutable"
admin_web_digest="$(value "$manifest" admin_web_image_digest)"
checkout_web_digest="$(value "$manifest" checkout_web_image_digest)"
nginx_digest="$(value "$manifest" nginx_image_digest)"
rollback_digest="$(value "$manifest" rollback_image_digest)"
for digest_spec in \
  "admin_web_image_digest:$admin_web_digest" \
  "checkout_web_image_digest:$checkout_web_digest" \
  "nginx_image_digest:$nginx_digest" \
  "rollback_image_digest:$rollback_digest"; do
  key="${digest_spec%%:*}"
  digest="${digest_spec#*:}"
  hex64 "${digest#sha256:}" || die "$key is not immutable"
done
configured_images="$("${compose[@]}" config --images)" || die "compose configuration is invalid"
for digest in "$app_digest" "$admin_web_digest" "$checkout_web_digest" "$nginx_digest"; do
  grep -Eq "(^|@)${digest}$" <<<"$configured_images" || die "compose target does not reference approved digest $digest"
done
expected_migrations="$(value "$manifest" migrations_tree_sha256)"; hex64 "$expected_migrations" || die "invalid migration tree digest"
actual_migrations="$(cd "$repo_dir" && find migrations -type f -name '*.sql' | LC_ALL=C sort | while IFS= read -r file; do sha256sum "$file"; done | sha256sum | awk '{print $1}')"
[[ "$actual_migrations" == "$expected_migrations" ]] || die "migration bytes differ from approved release"
expected_m44="$(sha256sum "$repo_dir/migrations/000044_activation_attestation_provenance.up.sql" | awk '{print $1}')"
expected_m45="$(sha256sum "$repo_dir/migrations/000045_activation_retroactive_impact_containment.up.sql" | awk '{print $1}')"
expected_m46="$(sha256sum "$repo_dir/migrations/000046_restore_candidate_isolation.up.sql" | awk '{print $1}')"
expected_m47="$(sha256sum "$repo_dir/migrations/000047_restore_manifest_v2.up.sql" | awk '{print $1}')"
expected_m48="$(sha256sum "$repo_dir/migrations/000048_restore_capability_role_hardening.up.sql" | awk '{print $1}')"
expected_m49="$(sha256sum "$repo_dir/migrations/000049_blocked_promotion_recovery_v2.up.sql" | awk '{print $1}')"
expected_m50="$(sha256sum "$repo_dir/migrations/000050_restore_manifest_recovery_health.up.sql" | awk '{print $1}')"
expected_m51="$(sha256sum "$repo_dir/migrations/000051_restore_manifest_v29_evidence_domains.up.sql" | awk '{print $1}')"
expected_m52="$(sha256sum "$repo_dir/migrations/000052_cumulative_funding_foundation.up.sql" | awk '{print $1}')"
expected_m53="$(sha256sum "$repo_dir/migrations/000053_cumulative_candidate_classifier.up.sql" | awk '{print $1}')"
expected_m54="$(sha256sum "$repo_dir/migrations/000054_v3_funding_evidence_foundation.up.sql" | awk '{print $1}')"

drill_run_id="$(value "$drill" drill_run_id)"; uuid "$drill_run_id" || die "invalid restore drill run identity"
drill_target="$(value "$drill" target_database)"; [[ "$drill_target" =~ ^[a-z0-9_]{1,63}$ ]] || die "invalid restore drill target identity"
drill_epoch="$(value "$drill" completed_at_epoch)"; [[ "$drill_epoch" =~ ^[0-9]{1,10}$ ]] || die "invalid restore drill timestamp"
gate_now_epoch="$(date -u +%s)"; [[ "$gate_now_epoch" =~ ^[0-9]{1,10}$ ]] || die "system UTC clock is invalid"
(( gate_now_epoch - drill_epoch >= 0 && gate_now_epoch - drill_epoch <= max_drill_age )) || die "backup/restore drill is stale or future-dated"
[[ "$(value "$drill" result)" == PASS ]] || die "latest isolated restore drill did not pass"
[[ "$(wc -l < "$drill")" -eq 21 ]] || die "drill evidence is not canonical V3"
drill_backup_id="$(value "$drill" backup_id)"
[[ "$drill_backup_id" =~ ^[A-Za-z0-9._:-]{8,128}$ ]] || die "drill evidence has invalid backup identity"
drill_backup_completed_at="$(value "$drill" backup_completed_at)"
[[ "$drill_backup_completed_at" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || die "drill evidence has invalid backup completion time"
drill_backup_epoch="$(date -u -d "$drill_backup_completed_at" +%s 2>/dev/null)" || die "drill evidence backup completion time is not a real UTC instant"
(( drill_backup_epoch <= drill_epoch )) || die "drill evidence predates its signed backup"
drill_backup="$(value "$drill" backup_sha256)"; hex64 "$drill_backup" || die "restore drill lacks immutable backup evidence"
[[ "$(value "$drill" migrations_tree_sha256)" == "$expected_migrations" ]] || die "restore drill used different migration bytes"
[[ "$(value "$drill" format)" == w2cpay-dr-drill-evidence-v3 && "$(value "$drill" schema_version)" == 54 && "$(value "$drill" approved)" == false && "$(value "$drill" runtime_disposition)" == RESTORE_CANDIDATE && "$(value "$drill" staged_domains)" == 34 && "$(value "$drill" remaining_chunks)" == 0 && "$(value "$drill" manifest_state)" == DRILL_VERIFIED && "$(value "$drill" expected_chunks)" == "$(value "$drill" built_chunks)" ]] || die "drill evidence is not a complete isolated unapproved V54 candidate"
for numeric_key in total_rows expected_chunks built_chunks; do
  [[ "$(value "$drill" "$numeric_key")" =~ ^(0|[1-9][0-9]{0,18})$ ]] || die "drill evidence has invalid $numeric_key"
done
hex64 "$(value "$drill" manifest_root_sha256)" || die "drill evidence lacks canonical V2 root"
drill_rpo="$(value "$drill" observed_rpo_seconds)"; drill_rto="$(value "$drill" observed_rto_seconds)"
[[ "$drill_rpo" =~ ^[0-9]{1,10}$ && "$drill_rto" =~ ^[0-9]{1,10}$ && "$drill_rpo" -le "$max_drill_rpo" && "$drill_rto" -le "$max_drill_rto" ]] || die "restore drill exceeded the production RPO/RTO policy"
[[ "$drill_rpo" -eq $(( drill_epoch - drill_backup_epoch )) ]] || die "drill RPO is inconsistent with signed backup completion time"

provider_acceptance="$(/bin/sh "$repo_dir/deploy/discovery/provider-acceptance-preflight.sh" \
  "$provider_manifest_a" "$provider_manifest_b" "$provider_dsn_a" "$provider_dsn_b" \
  "$provider_dsn_aggregator" "$provider_dsn_promoter" "$provider_evidence_a" \
  "$provider_evidence_b" "$activation_export" "$provider_report" \
  "$provider_reviewer_a_pub" "$provider_reviewer_a_sig" "$provider_reviewer_b_pub" \
  "$provider_reviewer_b_sig" "$provider_reviewer_a_pin" "$provider_reviewer_b_pin" \
  "$activation_service")" || die "production provider acceptance is BLOCKED"
[[ "$provider_acceptance" == '{"status":"PASS","code":"PRODUCTION_PROVIDER_ACCEPTED",'* ]] || die "production provider acceptance did not return canonical PASS"
/bin/sh "$repo_dir/deploy/discovery/verify-recovery-readiness.sh" "$release_summary_service" >/dev/null || die "production recovery health is BLOCKED"
/bin/sh "$repo_dir/deploy/discovery/verify-payment-matcher-compatibility.sh" \
  "$release_summary_service" >/dev/null || \
  die "DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE"

for service in api worker watcher rate-ingestor matcher reconciler postgres redis; do
  cid="$("${compose[@]}" ps --all -q "$service")"; [[ -n "$cid" ]] || die "$service container is absent"
  health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid")"
  [[ "$health" == healthy ]] || die "$service is not healthy ($health)"
done

attestation="$(value "$activation_export" attestation_id)"; uuid "$attestation" || die "invalid activation attestation"
summary="$(PGTZ=UTC PGSERVICEFILE="$release_summary_service" psql 'service=restore-release-exporter' -X -A -t -q -v ON_ERROR_STOP=1 -F '|' -c "SELECT result_disposition,result_generation,extract(epoch FROM result_changed_at)::bigint,result_schema_version,result_schema_dirty,result_marker_id,result_restore_run_id,result_backup_id,result_observed_rpo_seconds,result_observed_rto_seconds,result_manifest_state,encode(result_manifest_sha256,'hex'),result_verified,result_approved,result_approval_generation,result_unresolved_activation_impacts,result_unassessed_revocations FROM infra.restore_release_summary_v1()")" || die "global restore/release summary query failed"
IFS='|' read -r disposition generation changed_at schema_version schema_dirty marker_id restore_run_id backup_id observed_rpo observed_rto manifest_state db_manifest verified approved approval_generation unresolved_impacts unassessed_revocations extra <<<"$summary"
[[ -z "${extra:-}" && "$disposition" == LIVE && "$generation" =~ ^[0-9]+$ && -n "$changed_at" && "$schema_version" == 54 && "$schema_dirty" == f && "$unresolved_impacts" == 0 && "$unassessed_revocations" == 0 ]] || die "global release summary is non-LIVE, dirty, wrong-schema, or has unresolved historical activation impact"
approved_restore_run="$(value "$manifest" approved_restore_run_id)"
if [[ "$generation" == 1 ]]; then
  [[ -z "$approved_restore_run" && "$(value "$manifest" allow_initial_live)" == true && "$manifest_state" == NOT_APPLICABLE && "$verified" == f && "$approved" == f ]] || die "initial LIVE generation requires explicit signed release policy"
else
  uuid "$approved_restore_run" || die "signed release manifest lacks approved V2 restore run identity"
  v2="$(PGTZ=UTC PGSERVICEFILE="$release_summary_service" psql 'service=restore-release-exporter' -X -A -t -q -v ON_ERROR_STOP=1 -F '|' -v run="$approved_restore_run" -c "SELECT result_run_id,result_purpose,result_disposition,result_generation,result_schema_version,result_schema_dirty,result_total_rows,result_expected_chunks,result_staged_domains,result_built_chunks,result_remaining_chunks,encode(result_root_sha256,'hex'),result_verified,result_approved,result_manifest_state,result_unresolved_activation_impacts,result_unassessed_revocations,result_approval_generation FROM infra.restore_manifest_v2_status_v1(:'run'::uuid)")" || die "V2 production restore status query failed"
  IFS='|' read -r v2_run v2_purpose v2_disposition v2_generation v2_schema v2_dirty v2_rows v2_expected v2_staged v2_built v2_remaining v2_root v2_verified v2_approved v2_state v2_impacts v2_revocations v2_approval_generation v2_extra <<<"$v2"
  [[ -z "${v2_extra:-}" && "$v2_run" == "$approved_restore_run" && "$v2_purpose" == PRODUCTION_RESTORE && "$v2_disposition" == LIVE && "$v2_generation" == "$generation" && "$v2_schema" == 54 && "$v2_dirty" == f && "$v2_staged" == 34 && "$v2_built" == "$v2_expected" && "$v2_remaining" == 0 && "$v2_root" =~ ^[0-9a-f]{64}$ && "$v2_verified" == t && "$v2_approved" == t && "$v2_state" == APPROVED && "$v2_impacts" == 0 && "$v2_revocations" == 0 && "$v2_approval_generation" == "$generation" ]] || die "signed V2 production restore is absent, stale, incomplete, or unapproved"
fi

probe_compatibility(){
  local image="$1" label="$2" compatibility="$tmp_dir/$2-compatibility"
  docker image inspect "$image" >/dev/null || die "$label image digest is unavailable locally"
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 10001:10001 --entrypoint /bin/sh "$image" -ec 'test -x /app/api && test -x /app/worker && test -x /app/watcher && test -x /app/matcher && test -x /app/reconciler && test -x /app/restore-candidate && cat /app/release-compatibility.env' >"$compatibility" || die "$label image is missing required V46 runtimes or compatibility evidence"
  [[ "$(value "$compatibility" schema_min_version)" == 54 && "$(value "$compatibility" schema_max_version)" == 54 && "$(value "$compatibility" schema_lease_abi)" == 1 ]] || die "$label image schema range or lease ABI is incompatible"
  [[ "$(value "$compatibility" migration_44_sha256)" == "$expected_m44" && "$(value "$compatibility" migration_45_sha256)" == "$expected_m45" && "$(value "$compatibility" migration_46_sha256)" == "$expected_m46" && "$(value "$compatibility" migration_47_sha256)" == "$expected_m47" && "$(value "$compatibility" migration_48_sha256)" == "$expected_m48" && "$(value "$compatibility" migration_49_sha256)" == "$expected_m49" && "$(value "$compatibility" migration_50_sha256)" == "$expected_m50" && "$(value "$compatibility" migration_51_sha256)" == "$expected_m51" && "$(value "$compatibility" migration_52_sha256)" == "$expected_m52" && "$(value "$compatibility" migration_53_sha256)" == "$expected_m53" && "$(value "$compatibility" migration_54_sha256)" == "$expected_m54" && "$(value "$compatibility" migrations_tree_sha256)" == "$actual_migrations" ]] || die "$label image migration compatibility bytes differ"
}
probe_compatibility "$app_digest" target
probe_compatibility "$rollback_digest" rollback

# Stdout is an ABI consumed by update.sh. Keep it to one canonical line so a
# caller cannot accidentally persist a human log line or an ambiguous digest as
# rollback authority. All failures are emitted by die() on stderr.
printf 'release_image_digest=%s;admin_web_image_digest=%s;checkout_web_image_digest=%s;nginx_image_digest=%s;rollback_image_digest=%s;migrations_tree_sha256=%s\n' \
  "$app_digest" "$admin_web_digest" "$checkout_web_digest" "$nginx_digest" \
  "$rollback_digest" "$actual_migrations"
