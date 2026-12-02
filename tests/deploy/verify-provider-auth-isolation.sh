#!/bin/sh
set -eu

root=${1:-/workspace}
verify="$root/deploy/discovery/verify-provider-auth-readiness.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

printf '%s' 'test-only-provider-key-slot-a-0001' > "$tmp/key-a"
printf '%s' 'test-only-provider-key-slot-b-0002' > "$tmp/key-b"
chown 10001:10001 "$tmp/key-a" "$tmp/key-b"
chmod 600 "$tmp/key-a" "$tmp/key-b"
hash_a=$(sha256sum "$tmp/key-a" | awk '{print $1}')
hash_b=$(sha256sum "$tmp/key-b" | awk '{print $1}')
sed "s/^credential_fingerprint=.*/credential_fingerprint=$hash_a/" "$root/tests/deploy/fixtures/discovery-a.env" > "$tmp/a.env"
sed "s/^credential_fingerprint=.*/credential_fingerprint=$hash_b/" "$root/tests/deploy/fixtures/discovery-b.env" > "$tmp/b.env"

"$verify" "$tmp/a.env" "$tmp/b.env" "$tmp/key-a" "$tmp/key-b" secret://provider-key-a-v1 secret://provider-key-b-v1

if "$verify" "$tmp/a.env" "$tmp/b.env" "$tmp/key-a" "$tmp/key-a" secret://provider-key-a-v1 secret://provider-key-b-v1 >/dev/null 2>&1; then
  echo 'shared A/B provider key was accepted' >&2; exit 1
fi
ln -s "$tmp/key-a" "$tmp/key-link"
if "$verify" "$tmp/a.env" "$tmp/b.env" "$tmp/key-link" "$tmp/key-b" secret://provider-key-a-v1 secret://provider-key-b-v1 >/dev/null 2>&1; then
  echo 'symlink provider key was accepted' >&2; exit 1
fi
chmod 640 "$tmp/key-a"
if "$verify" "$tmp/a.env" "$tmp/b.env" "$tmp/key-a" "$tmp/key-b" secret://provider-key-a-v1 secret://provider-key-b-v1 >/dev/null 2>&1; then
  echo 'group-readable provider key was accepted' >&2; exit 1
fi
chmod 600 "$tmp/key-a"
printf '\n' >> "$tmp/key-a"
if "$verify" "$tmp/a.env" "$tmp/b.env" "$tmp/key-a" "$tmp/key-b" secret://provider-key-a-v1 secret://provider-key-b-v1 >/dev/null 2>&1; then
  echo 'provider key with newline was accepted' >&2; exit 1
fi
printf '%s' 'test-only-provider-key-slot-a-0001' > "$tmp/key-a"
chown 0:0 "$tmp/key-a"
chmod 600 "$tmp/key-a"
if "$verify" "$tmp/a.env" "$tmp/b.env" "$tmp/key-a" "$tmp/key-b" secret://provider-key-a-v1 secret://provider-key-b-v1 >/dev/null 2>&1; then
  echo 'wrong-owner provider key was accepted' >&2; exit 1
fi
chown 10001:10001 "$tmp/key-a"
if "$verify" "$tmp/a.env" "$tmp/b.env" "$tmp/key-a" "$tmp/key-b" secret://blocked-change-me-a secret://provider-key-b-v1 >/dev/null 2>&1; then
  echo 'placeholder provider credential reference was accepted' >&2; exit 1
fi
printf '%s' 'short-key' > "$tmp/key-a"
chown 10001:10001 "$tmp/key-a"
chmod 600 "$tmp/key-a"
if "$verify" "$tmp/a.env" "$tmp/b.env" "$tmp/key-a" "$tmp/key-b" secret://provider-key-a-v1 secret://provider-key-b-v1 >/dev/null 2>&1; then
  echo 'low-entropy short production provider key was accepted' >&2; exit 1
fi

echo 'Discovery provider authentication isolation: PASS'
