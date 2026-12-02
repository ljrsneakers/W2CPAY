#!/usr/bin/env sh
set -eu

repo_dir="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
cert_dir="${W2CPAY_TLS_CERT_DIR:-$repo_dir/deploy/nginx/certs}"
cert_file="$cert_dir/tls.crt"
key_file="$cert_dir/tls.key"

command -v openssl >/dev/null 2>&1 || {
  echo "openssl is required" >&2
  exit 1
}

if [ -e "$cert_file" ] || [ -e "$key_file" ]; then
  echo "Refusing to overwrite an existing development certificate." >&2
  exit 1
fi

mkdir -p "$cert_dir"
umask 077
MSYS_NO_PATHCONV=1 openssl req -x509 -nodes -newkey rsa:2048 -sha256 -days 30 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout "$key_file" \
  -out "$cert_file"
chmod 0644 "$key_file"
chmod 0644 "$cert_file"

echo "Development certificate created under $cert_dir."
echo "It is self-signed, world-readable for container UID 101, and must never be used in production."

