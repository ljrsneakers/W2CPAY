#!/bin/sh
set -eu

root=${1:-/workspace}; monitor="$root/deploy/discovery/monitor-production-activation.sh"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
att=43000000-0000-7000-8000-000000000001
cat > "$tmp/service.conf" <<EOF
[activation-verifier]
user=w2cpay_activation_verifier_login
host=postgres
dbname=w2cpay
EOF
printf 'attestation_id=%s\n' "$att" > "$tmp/export.env"
chmod 600 "$tmp/service.conf" "$tmp/export.env"
mkdir "$tmp/bin"
cat > "$tmp/bin/psql" <<'EOF'
#!/bin/sh
[ "${MOCK_STATUS:-}" != DB_ERROR ] || exit 1
printf '%s|%s|%s|%s|%s\n' "$MOCK_ATTESTATION" "$MOCK_STATUS" "$MOCK_VALID_UNTIL" "$MOCK_REMAINING" "$MOCK_REVOKED_AT"
EOF
cat > "$tmp/bin/docker" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$MOCK_DOCKER_LOG"
EOF
chmod 755 "$tmp/bin/psql" "$tmp/bin/docker"
export PATH="$tmp/bin:$PATH" MOCK_ATTESTATION=$att MOCK_DOCKER_LOG="$tmp/docker.log"

run_case() {
  status=$1 remaining=$2 revoked=$3 expected_exit=$4
  rm -f "$tmp/docker.log"
  export MOCK_STATUS=$status MOCK_REMAINING=$remaining MOCK_REVOKED_AT=$revoked MOCK_VALID_UNTIL=$(( $(date +%s) + remaining ))
  set +e; "$monitor" "$tmp/service.conf" "$tmp/export.env" >/dev/null 2>&1; actual=$?; set -e
  [ "$actual" -eq "$expected_exit" ] || { echo "$status exit=$actual expected=$expected_exit" >&2; exit 1; }
}

run_case ACTIVE 172800 null 0
[ ! -e "$tmp/docker.log" ] || { echo 'ACTIVE stopped services' >&2; exit 1; }
run_case EXPIRING 3600 null 2
[ ! -e "$tmp/docker.log" ] || { echo 'EXPIRING stopped services instead of alerting' >&2; exit 1; }
for terminal in EXPIRED REVOKED INVALIDATED; do
  revoked=null; [ "$terminal" = REVOKED ] && revoked=$(date +%s)
  run_case "$terminal" 0 "$revoked" 4
  line=$(cat "$tmp/docker.log")
  expected='compose --profile production-discovery stop --timeout 30 discovery-collector-a discovery-collector-b discovery-aggregator discovery-promoter'
  [ "$line" = "$expected" ] || { echo "$terminal stop allowlist mismatch: $line" >&2; exit 1; }
  case "$line" in *api*|*worker*|*postgres*|*redis*|*matcher*|*finality*) echo 'non-discovery service entered stop allowlist' >&2; exit 1;; esac
done
run_case DB_ERROR 0 null 3
[ ! -e "$tmp/docker.log" ] || { echo 'database outage triggered an unauthenticated stop decision' >&2; exit 1; }

chown 10001:10001 "$tmp/service.conf"
run_case ACTIVE 172800 null 3
[ ! -e "$tmp/docker.log" ] || { echo 'non-root configuration triggered Docker action' >&2; exit 1; }

echo 'Activation lifecycle deployment monitor: PASS'
