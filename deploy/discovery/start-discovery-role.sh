#!/bin/sh
set -eu

role=${1:-}
slot=${2:-}
shift 2 || true

[ "${W2CPAY_ENVIRONMENT:-}" = production ] || {
  echo 'production discovery roles require W2CPAY_ENVIRONMENT=production' >&2
  exit 1
}
[ "${W2CPAY_DISCOVERY_PRODUCTION_GATE:-}" = INDEPENDENCE_REVIEWED ] || {
  echo 'production discovery preflight gate is not satisfied' >&2
  exit 1
}
[ -r "${W2CPAY_DATABASE_URL_FILE:-}" ] && [ -s "${W2CPAY_DATABASE_URL_FILE:-}" ] || {
  echo 'purpose-specific database URL secret is missing' >&2
  exit 1
}

case "$role" in
  collector)
    case "$slot" in A|B) ;; *) echo 'collector slot must be A or B' >&2; exit 1 ;; esac
    [ "${W2CPAY_DISCOVERY_COLLECTOR_SLOT:-}" = "$slot" ] || {
      echo 'collector slot environment does not match its deployment slot' >&2
      exit 1
    }
    [ -z "${W2CPAY_DISCOVERY_PROVIDER_API_KEY+x}" ] || {
      echo 'plaintext provider API key environment is forbidden' >&2
      exit 1
    }
    [ "${W2CPAY_DISCOVERY_PROVIDER_AUTH_SCHEME:-}" = API_KEY_HEADER ] || {
      echo 'production collector requires API_KEY_HEADER provider auth' >&2
      exit 1
    }
    [ -n "${W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF:-}" ] &&
      [ "${W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF#secret://blocked-change-me-}" = "${W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF}" ] || {
      echo 'reviewed provider credential reference is required' >&2
      exit 1
    }
    [ "${W2CPAY_DISCOVERY_PROVIDER_API_KEY_FILE:-}" = /run/w2cpay-secrets/provider_api_key ] &&
      [ -f /run/w2cpay-secrets/provider_api_key ] &&
      [ ! -L /run/w2cpay-secrets/provider_api_key ] || {
      echo 'slot-specific provider API key file is missing or invalid' >&2
      exit 1
    }
    ;;
  aggregator|promoter)
    [ "$slot" = NONE ] || { echo "$role cannot have a provider slot" >&2; exit 1; }
    # Database-only roles are deliberately secretless except for their DSN.
    # Fail closed if a future Compose edit injects provider material.
    if env | grep -Eiq '(^|_)(TRON|PROVIDER|CREDENTIAL|API_KEY|TOKEN|SECRET)(_.*)?='; then
      echo "$role received forbidden provider or credential environment" >&2
      exit 1
    fi
    secret_count=$(find /run/secrets -mindepth 1 -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' ')
    [ "$secret_count" = 1 ] && [ -f /run/secrets/database_url ] || {
      echo "$role must receive exactly one database_url secret" >&2
      exit 1
    }
    ;;
  *) echo 'unknown discovery role' >&2; exit 1 ;;
esac

exec "$@"
