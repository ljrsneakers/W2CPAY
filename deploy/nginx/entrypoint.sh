#!/bin/sh
set -eu

runtime_dir=/run/w2cpay-tls
runtime_cert="$runtime_dir/tls.crt"
runtime_key="$runtime_dir/tls.key"
mkdir -p "$runtime_dir"
umask 077

if [ -r /certs/tls.crt ] && [ -r /certs/tls.key ]; then
  cp /certs/tls.crt "$runtime_cert"
  cp /certs/tls.key "$runtime_key"
elif [ -r /certs/fullchain.pem ] && [ -r /certs/privkey.pem ]; then
  cp /certs/fullchain.pem "$runtime_cert"
  cp /certs/privkey.pem "$runtime_key"
else
  case "${W2CPAY_ENVIRONMENT:-production}" in
    development|test)
      echo "WARNING: no TLS certificate mounted; generating an ephemeral development certificate" >&2
      openssl req -x509 -nodes -newkey rsa:2048 -sha256 -days 1 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -keyout "$runtime_key" \
        -out "$runtime_cert" >/dev/null 2>&1
      ;;
    *)
      echo "Refusing to start without a readable production TLS certificate" >&2
      exit 1
      ;;
  esac
fi

chmod 0600 "$runtime_key"
chmod 0644 "$runtime_cert"

exec "$@"

