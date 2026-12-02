#!/bin/sh
set -eu

[ "$#" -eq 6 ] || {
  echo 'usage: verify-production-readiness.sh MANIFEST_A MANIFEST_B DSN_A DSN_B DSN_AGGREGATOR DSN_PROMOTER' >&2
  exit 2
}

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
"$root/deploy/finality/verify-independence-manifests.sh" "$1" "$2"

for file in "$3" "$4" "$5" "$6"; do
  [ -f "$file" ] && [ -r "$file" ] && [ -s "$file" ] || {
    echo "missing or empty discovery DSN file: $file" >&2
    exit 1
  }
  case "$(cat "$file")" in *CHANGE_ME*|*change-me*|*example*)
    echo "placeholder discovery DSN rejected: $file" >&2
    exit 1
  esac
done

[ "$3" != "$4" ] && [ "$3" != "$5" ] && [ "$3" != "$6" ] && \
  [ "$4" != "$5" ] && [ "$4" != "$6" ] && [ "$5" != "$6" ] || {
  echo 'discovery roles must use different DSN files' >&2
  exit 1
}

hash_a=$(sha256sum "$3" | awk '{print $1}')
hash_b=$(sha256sum "$4" | awk '{print $1}')
hash_aggregator=$(sha256sum "$5" | awk '{print $1}')
hash_promoter=$(sha256sum "$6" | awk '{print $1}')
[ "$hash_a" != "$hash_b" ] && [ "$hash_a" != "$hash_aggregator" ] && [ "$hash_a" != "$hash_promoter" ] && \
  [ "$hash_b" != "$hash_aggregator" ] && [ "$hash_b" != "$hash_promoter" ] && \
  [ "$hash_aggregator" != "$hash_promoter" ] || {
  echo 'discovery roles must use distinct DSN contents' >&2
  exit 1
}

dsn_principal() {
  sed -n 's#^postgres\(ql\)\{0,1\}://\([^:/@]*\):.*#\2#p' "$1"
}
manifest_principal() {
  sed -n 's/^database_principal=//p' "$1"
}
principal_a=$(dsn_principal "$3")
principal_b=$(dsn_principal "$4")
principal_aggregator=$(dsn_principal "$5")
principal_promoter=$(dsn_principal "$6")
[ -n "$principal_a" ] && [ -n "$principal_b" ] && [ -n "$principal_aggregator" ] && [ -n "$principal_promoter" ] || {
  echo 'discovery DSNs must contain explicit PostgreSQL LOGIN names' >&2
  exit 1
}
[ "$principal_a" != "$principal_b" ] && [ "$principal_a" != "$principal_aggregator" ] && [ "$principal_a" != "$principal_promoter" ] && \
  [ "$principal_b" != "$principal_aggregator" ] && [ "$principal_b" != "$principal_promoter" ] && \
  [ "$principal_aggregator" != "$principal_promoter" ] || {
  echo 'discovery roles must use distinct PostgreSQL LOGINs' >&2
  exit 1
}
[ "$principal_a" = "$(manifest_principal "$1")" ] && [ "$principal_b" = "$(manifest_principal "$2")" ] || {
  echo 'collector DSN LOGIN does not match its reviewed manifest' >&2
  exit 1
}
[ "$principal_aggregator" = w2cpay_discovery_aggregator_login ] || {
  echo 'aggregator DSN must use w2cpay_discovery_aggregator_login' >&2
  exit 1
}
[ "$principal_promoter" = w2cpay_discovery_promoter_login ] || {
  echo 'promoter DSN must use w2cpay_discovery_promoter_login' >&2
  exit 1
}

echo 'production discovery deployment preflight: PASS'
