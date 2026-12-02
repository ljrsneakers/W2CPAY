#!/bin/sh
set -eu
slot=${1:?slot required}; shift
/bin/sh /opt/w2cpay/verify-independence-manifests.sh /run/finality-manifests/a.env /run/finality-manifests/b.env
[ "$(sed -n 's/^slot=//p' "/run/finality-manifests/$(printf '%s' "$slot" | tr A-Z a-z).env")" = "$slot" ] || exit 1
exec "$@"
