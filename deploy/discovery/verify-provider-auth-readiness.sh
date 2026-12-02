#!/bin/sh
set -eu

[ "$#" -eq 6 ] || {
  echo 'usage: verify-provider-auth-readiness.sh MANIFEST_A MANIFEST_B API_KEY_A API_KEY_B CREDENTIAL_REF_A CREDENTIAL_REF_B' >&2
  exit 2
}

manifest_value() { sed -n "s/^$2=//p" "$1"; }

[ "$5" != "$6" ] || { echo 'A/B provider credential references must differ' >&2; exit 1; }
for ref in "$5" "$6"; do
  case "$ref" in
    secret://blocked-change-me-*|'') echo 'reviewed provider credential reference is required' >&2; exit 1 ;;
  esac
  [ "${#ref}" -ge 8 ] && [ "${#ref}" -le 255 ] || {
    echo 'provider credential reference length rejected' >&2; exit 1
  }
  printf '%s' "$ref" | LC_ALL=C grep -Eq '^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/@-]+$' || {
    echo 'provider credential reference is not canonical' >&2; exit 1
  }
done

[ "$3" != "$4" ] || { echo 'A/B provider key paths must differ' >&2; exit 1; }
for key_file in "$3" "$4"; do
  [ -f "$key_file" ] && [ ! -L "$key_file" ] && [ -r "$key_file" ] || {
    echo 'provider API key must be a readable regular non-symlink file' >&2
    exit 1
  }
  size=$(wc -c < "$key_file" | tr -d ' ')
  [ "$size" -ge 32 ] && [ "$size" -le 512 ] || {
    echo 'provider API key length rejected' >&2
    exit 1
  }
  printable=$(LC_ALL=C tr -cd '\041-\176' < "$key_file" | wc -c | tr -d ' ')
  [ "$printable" = "$size" ] || {
    echo 'provider API key must be printable ASCII without whitespace' >&2
    exit 1
  }
  owner=$(stat -c '%u' "$key_file")
  [ "$owner" = 10001 ] || { echo 'provider API key owner must be runtime UID 10001' >&2; exit 1; }
  mode=$(stat -c '%a' "$key_file")
  case "$mode" in 400|600) ;; *) echo 'provider API key mode must be 0400 or 0600' >&2; exit 1;; esac
done

hash_a=$(sha256sum "$3" | awk '{print $1}')
hash_b=$(sha256sum "$4" | awk '{print $1}')
[ "$hash_a" != "$hash_b" ] || { echo 'A/B provider API keys must differ' >&2; exit 1; }
[ "$hash_a" = "$(manifest_value "$1" credential_fingerprint)" ] || {
  echo 'slot A provider API key does not match reviewed credential fingerprint' >&2
  exit 1
}
[ "$hash_b" = "$(manifest_value "$2" credential_fingerprint)" ] || {
  echo 'slot B provider API key does not match reviewed credential fingerprint' >&2
  exit 1
}

echo 'production discovery provider authentication preflight: PASS'
