#!/usr/bin/env bash
set -Eeuo pipefail

source_repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
test_root="$(mktemp -d)"

cleanup() {
  rm -rf -- "$test_root"
}
trap cleanup EXIT

default_config="$test_root/default.json"
profile_config="$test_root/finality.json"
python_bin="${W2CPAY_TEST_PYTHON:-}"

if [[ -z "$python_bin" ]]; then
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import json, pathlib, sys' >/dev/null 2>&1; then
      python_bin="$candidate"
      break
    fi
  done
fi
if [[ -z "$python_bin" ]] ||
   ! "$python_bin" -c 'import json, pathlib, sys' >/dev/null 2>&1; then
  echo "SECURITY TEST FAILED: set W2CPAY_TEST_PYTHON to a working Python 3 executable" >&2
  exit 2
fi

compose=(docker compose)
compose_file="$source_repo/docker-compose.yml"
env_file="$source_repo/.env.example"
if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null &&
   command -v docker.exe >/dev/null 2>&1 &&
   command -v wslpath >/dev/null 2>&1; then
  compose=(docker.exe compose)
  compose_file="$(wslpath -m "$compose_file")"
  env_file="$(wslpath -m "$env_file")"
fi

COMPOSE_PROFILES= "${compose[@]}" \
  --file "$compose_file" \
  --env-file "$env_file" \
  config --format json > "$default_config"

COMPOSE_PROFILES= "${compose[@]}" \
  --file "$compose_file" \
  --env-file "$env_file" \
  --profile finality-attestors \
  config --format json > "$profile_config"

"$python_bin" - "$default_config" "$profile_config" <<'PY'
import json
import pathlib
import sys


def fail(message):
    raise SystemExit(f"SECURITY TEST FAILED: {message}")


default_model = json.loads(pathlib.Path(sys.argv[1]).read_text())
profile_model = json.loads(pathlib.Path(sys.argv[2]).read_text())
service_names = ("finality-attestor-a", "finality-attestor-b")

for service_name in service_names:
    if service_name in default_model["services"]:
        fail(f"{service_name} is active without the explicit profile")
    if service_name not in profile_model["services"]:
        fail(f"{service_name} is missing from the explicit profile")

expected = {
    "finality-attestor-a": {
        "slot": "A",
        "profile": "finality-collector-a",
        "network": "finality-egress-a",
        "database_network": "finality-database-a",
        "secret": "database_finality_attestor_a_url",
        "target": "finality_attestor_a_database_url",
        "heartbeat": "/tmp/w2cpay-finality-attestor-a-heartbeat",
    },
    "finality-attestor-b": {
        "slot": "B",
        "profile": "finality-collector-b",
        "network": "finality-egress-b",
        "database_network": "finality-database-b",
        "secret": "database_finality_attestor_b_url",
        "target": "finality_attestor_b_database_url",
        "heartbeat": "/tmp/w2cpay-finality-attestor-b-heartbeat",
    },
}

for service_name, wanted in expected.items():
    service = profile_model["services"][service_name]
    if set(service.get("profiles", [])) != {
        "finality-attestors",
        wanted["profile"],
    }:
        fail(f"{service_name} does not have the required aggregate/slot profiles")
    if service.get("entrypoint") != [
        "/bin/sh",
        "/opt/w2cpay/start-independent-slot.sh",
        wanted["slot"],
        "/app/finality-attestor",
    ]:
        fail(f"{service_name} bypasses the independence check or dedicated binary")
    if set(service.get("networks", {})) != {
        wanted["database_network"],
        wanted["network"],
    }:
        fail(f"{service_name} has an unsafe or missing network attachment")
    if any(
        network in service.get("networks", {})
        for network in ("application", "api-proxy", "cache", "egress")
    ):
        fail(f"{service_name} joined a shared application/cache/egress network")
    if service.get("depends_on", {}).keys() != {"migrate"}:
        fail(f"{service_name} has an unexpected runtime dependency")
    if service.get("ports"):
        fail(f"{service_name} publishes a port")

    volumes = service.get("volumes", [])
    expected_targets = {
        "/opt/w2cpay/verify-independence-manifests.sh",
        "/opt/w2cpay/start-independent-slot.sh",
        "/run/finality-manifests/a.env",
        "/run/finality-manifests/b.env",
    }
    if {volume.get("target") for volume in volumes} != expected_targets:
        fail(f"{service_name} has missing or unexpected bind mounts")
    if any(
        volume.get("type") != "bind" or volume.get("read_only") is not True
        for volume in volumes
    ):
        fail(f"{service_name} has a writable or persistent volume")

    environment = service.get("environment", {})
    if any(key.startswith("W2CPAY_REDIS_") for key in environment):
        fail(f"{service_name} received Redis configuration")
    if environment.get("W2CPAY_HEARTBEAT_FILE") != wanted["heartbeat"]:
        fail(f"{service_name} does not have an independent heartbeat marker")
    if environment.get("W2CPAY_DATABASE_URL_FILE") != (
        f"/run/secrets/{wanted['target']}"
    ):
        fail(f"{service_name} does not use its purpose-specific DSN target")

    secrets = service.get("secrets", [])
    if secrets != [{"source": wanted["secret"], "target": wanted["target"]}]:
        fail(f"{service_name} mounts an unexpected or shared secret")
    health_command = " ".join(service.get("healthcheck", {}).get("test", []))
    if wanted["heartbeat"] not in health_command:
        fail(f"{service_name} healthcheck is not tied to its heartbeat")

if expected["finality-attestor-a"]["secret"] == expected["finality-attestor-b"]["secret"]:
    fail("A/B reference the same Compose secret")

networks = profile_model["networks"]
for network_name in ("finality-egress-a", "finality-egress-b"):
    network = networks.get(network_name, {})
    if network.get("driver") != "bridge" or network.get("internal") is True:
        fail(f"{network_name} is not a dedicated external bridge")
for network_name in ("finality-database-a", "finality-database-b"):
    if networks.get(network_name, {}).get("internal") is not True:
        fail(f"{network_name} is not a dedicated internal database network")

secret_a = profile_model["secrets"]["database_finality_attestor_a_url"]["file"]
secret_b = profile_model["secrets"]["database_finality_attestor_b_url"]["file"]
if secret_a == secret_b:
    fail("A/B Compose secrets resolve to the same host file")
PY

echo "003_finality_attestor_compose.sh: PASS"
