#!/bin/sh
set -eu

a=${1:?slot A manifest required}
b=${2:?slot B manifest required}
[ -r "$a" ] && [ -r "$b" ] || { echo 'independence manifest unreadable' >&2; exit 1; }

keys='slot provider_group_id provider_operator infrastructure_domain endpoint_origin credential_fingerprint egress_policy_id network_path_id database_principal attestor_identity'
value() {
  file=$1 key=$2
  count=$(grep -c "^${key}=" "$file" || true)
  [ "$count" -eq 1 ] || { echo "manifest key ${key} missing or duplicated" >&2; exit 1; }
  result=$(sed -n "s/^${key}=//p" "$file")
  case "$result" in ''|*CHANGE_ME*|*[!A-Za-z0-9._:/@+=-]*) echo "invalid manifest value ${key}" >&2; exit 1;; esac
  printf '%s' "$result"
}

for key in $keys; do
  av=$(value "$a" "$key"); bv=$(value "$b" "$key")
  [ "$av" != "$bv" ] || { echo "A/B independence collision: ${key}" >&2; exit 1; }
done
[ "$(value "$a" slot)" = A ] && [ "$(value "$b" slot)" = B ] || { echo 'slot identity mismatch' >&2; exit 1; }
for file in "$a" "$b"; do
  origin=$(value "$file" endpoint_origin)
  case "$origin" in https://* ) :;; *) echo 'endpoint_origin must be HTTPS' >&2; exit 1;; esac
  authority=${origin#https://}
  case "$authority" in ''|*/*|*@*|*'?'*|*'#'*) echo 'endpoint_origin must be a credential-free origin' >&2; exit 1;; esac
  fingerprint=$(value "$file" credential_fingerprint)
  [ "${#fingerprint}" -eq 64 ] || { echo 'credential fingerprint must be 64 characters' >&2; exit 1; }
  case "$fingerprint" in *[!0-9a-f]*) echo 'credential fingerprint must be lowercase hex' >&2; exit 1;; esac
done
echo 'finality A/B independence manifest: PASS'
