#!/usr/bin/env bash
set -Eeuo pipefail
tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' EXIT
fail(){ echo "009_v46_release_evidence_crypto.sh: FAIL: $*" >&2; exit 1; }
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/key-a.pem" >/dev/null 2>&1
openssl pkey -in "$tmp/key-a.pem" -pubout -out "$tmp/pub-a.pem" >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/key-b.pem" >/dev/null 2>&1
openssl pkey -in "$tmp/key-b.pem" -pubout -out "$tmp/pub-b.pem" >/dev/null 2>&1
printf 'result=PASS\nmigrations_tree_sha256=%064d\n' 0 >"$tmp/evidence-a"
printf 'result=PASS\nmigrations_tree_sha256=%064d\n' 1 >"$tmp/evidence-b"
cp "$tmp/evidence-a" "$tmp/evidence-a.original"
openssl dgst -sha256 -sign "$tmp/key-a.pem" -out "$tmp/evidence.sig" "$tmp/evidence-a"
openssl dgst -sha256 -verify "$tmp/pub-a.pem" -signature "$tmp/evidence.sig" "$tmp/evidence-a" >/dev/null || fail 'valid signature rejected'
if openssl dgst -sha256 -verify "$tmp/pub-b.pem" -signature "$tmp/evidence.sig" "$tmp/evidence-a" >/dev/null 2>&1; then fail 'replacement public key accepted'; fi
printf '\nforged=true\n' >>"$tmp/evidence-a"
if openssl dgst -sha256 -verify "$tmp/pub-a.pem" -signature "$tmp/evidence.sig" "$tmp/evidence-a" >/dev/null 2>&1; then fail 'tampered evidence accepted'; fi

# Reproduce the gate's one-open freeze: replacing the pathname after open must
# not change the bytes copied from the already-open descriptor.
cp "$tmp/evidence-a.original" "$tmp/live-evidence"
exec {evidence_fd}<"$tmp/live-evidence"
mv "$tmp/evidence-b" "$tmp/live-evidence"
cp "/proc/self/fd/$evidence_fd" "$tmp/frozen-evidence"
exec {evidence_fd}<&-
cmp -s "$tmp/evidence-a.original" "$tmp/frozen-evidence" || fail 'pathname replacement changed frozen bytes'
openssl dgst -sha256 -verify "$tmp/pub-a.pem" -signature "$tmp/evidence.sig" "$tmp/frozen-evidence" >/dev/null || fail 'frozen original signature rejected after pathname replacement'
if openssl dgst -sha256 -verify "$tmp/pub-a.pem" -signature "$tmp/evidence.sig" "$tmp/live-evidence" >/dev/null 2>&1; then fail 'replacement pathname incorrectly matches original signature'; fi
echo '009_v46_release_evidence_crypto.sh: PASS'
