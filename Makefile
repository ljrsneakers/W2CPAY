COMPOSE ?= docker compose
ENV_FILE ?= $(if $(wildcard .env),.env,.env.example)

.PHONY: help secrets rotate-db-credentials dev-cert build up down ps logs cluster-roles migrate admin enroll-admin-totp backup restore-check restore promote-restore update rollback config validate test-go-unit test-finality-attestor-provisioning test-tron-shadow-discovery test-tron-dual-source-discovery test-finalized-payment-matcher test-finalized-payment-matcher-concurrency test-matcher-deployment scripts-permissions

help:
	@echo "W2C Crypto Pay"
	@echo "  make secrets          Generate local secret files (never overwrites)"
	@echo "  make rotate-db-credentials  Rotate eight runtime DB password/DSN pairs"
	@echo "  make dev-cert         Generate a persistent local self-signed certificate"
	@echo "  make build            Build application and web images"
	@echo "  make up               Run migration, then start the stack"
	@echo "  make down             Stop the stack without deleting data"
	@echo "  make cluster-roles    Bootstrap twelve NOLOGIN roles before fresh-cluster restore"
	@echo "  make migrate          Run database migrations"
	@echo "  make admin ARGS='...' Run w2cpayctl in an isolated container"
	@echo "  make enroll-admin-totp  Enroll initial administrator TOTP in a local TTY"
	@echo "  make backup           Create encrypted PostgreSQL backup"
	@echo "  make restore-check FILE=/path/to/backup.enc"
	@echo "  make restore FILE=... TARGET=...  Controlled restore to an explicit database"
	@echo "  make promote-restore TARGET=...  Explicitly open a verified/reconciled restore"
	@echo "  make update           Pull/build, migrate, and restart safely"
	@echo "  make rollback         Use the one-time gate-approved application rollback authority"
	@echo "  make validate         Validate Compose and shell scripts"
	@echo "  make test-go-unit [PKGS='...']  Build+vet+test Go packages in a disposable --rm golang container"
	@echo "  make test-finality-attestor-provisioning  Destructive v25-v28 test on an explicit disposable PG16 database"
	@echo "  make test-tron-shadow-discovery  Destructive v26 test on an explicit disposable PG16 database"
	@echo "  make test-tron-dual-source-discovery  Destructive v27 test on an explicit disposable PG16 database"
	@echo "  make test-finalized-payment-matcher  Destructive V28 Matcher test on an explicit disposable PG16 database"
	@echo "  make test-finalized-payment-matcher-concurrency  Destructive two-session V28 Matcher test"
	@echo "  make test-matcher-deployment  Validate V28 Matcher Compose/restore capability wiring"

secrets:
	sh deploy/scripts/init-secrets.sh

rotate-db-credentials:
	W2CPAY_ENV_FILE=$(ENV_FILE) bash deploy/scripts/rotate-runtime-db-credentials.sh

dev-cert:
	sh deploy/scripts/generate-dev-certs.sh

build:
	$(COMPOSE) --env-file $(ENV_FILE) build

up:
	$(COMPOSE) --env-file $(ENV_FILE) up -d --build

down:
	$(COMPOSE) --env-file $(ENV_FILE) down

ps:
	$(COMPOSE) --env-file $(ENV_FILE) ps

logs:
	$(COMPOSE) --env-file $(ENV_FILE) logs -f --tail=200

cluster-roles:
	$(COMPOSE) --env-file $(ENV_FILE) exec -T postgres sh -ec \
	  'psql -X -v ON_ERROR_STOP=1 --username="$$POSTGRES_USER" --dbname=postgres' \
	  < db/bootstrap-cluster-roles.sql

migrate:
	$(COMPOSE) --env-file $(ENV_FILE) run --rm migrate up-to 54

admin:
	bash deploy/scripts/init-admin.sh $(ARGS)

enroll-admin-totp:
	bash deploy/scripts/enroll-admin-totp.sh

backup:
	bash deploy/scripts/backup.sh

restore-check:
	@test -n "$(FILE)" || (echo "FILE is required" >&2; exit 2)
	bash deploy/scripts/restore-check.sh "$(FILE)"

restore:
	@test -n "$(FILE)" || (echo "FILE is required" >&2; exit 2)
	@test -n "$(TARGET)" || (echo "TARGET is required" >&2; exit 2)
	bash deploy/scripts/restore.sh "$(FILE)" "$(TARGET)"

promote-restore:
	@test -n "$(TARGET)" || (echo "TARGET is required" >&2; exit 2)
	bash deploy/scripts/promote-restore.sh "$(TARGET)"

update:
	bash deploy/scripts/update.sh

rollback:
	bash deploy/scripts/rollback.sh

config:
	$(COMPOSE) --env-file $(ENV_FILE) config

validate:
	$(COMPOSE) --env-file $(ENV_FILE) config --quiet
	bash -n deploy/scripts/*.sh
	sh -n deploy/nginx/entrypoint.sh deploy/redis/entrypoint.sh deploy/redis/healthcheck.sh deploy/postgres/*.sh
	bash tests/deploy/001_update_auth_maintenance.sh
	bash tests/deploy/002_rollback_rate_health.sh
	bash tests/deploy/003_finality_attestor_compose.sh
	bash tests/deploy/006_restore_v28_matcher_gate.sh
	bash tests/deploy/007_v29_reconciler_runtime_gate.sh
	bash tests/deploy/008_v46_production_release_gate.sh
	bash tests/deploy/010_v46_restore_candidate_ordering.sh
	bash tests/deploy/011_v46_backup_metadata_authenticity.sh

test-go-unit:
	bash tests/docker/go-unit.sh $(PKGS)

test-finality-attestor-provisioning:
	@test -n "$$PGHOST" -a -n "$$PGPORT" -a -n "$$PGUSER" -a -n "$$PGDATABASE" || \
	  (echo "PGHOST, PGPORT, PGUSER, and PGDATABASE must name a disposable PG16 clean-v25-through-v28 database" >&2; exit 2)
	@test -n "$$W2CPAY_TEST_POSTGRES_PASSWORD" || \
	  (echo "W2CPAY_TEST_POSTGRES_PASSWORD is required" >&2; exit 2)
	sh tests/sql/026_finality_attestor_provisioning_security.sh

test-tron-shadow-discovery:
	@test -n "$$PGHOST" -a -n "$$PGPORT" -a -n "$$PGUSER" -a -n "$$PGDATABASE" || \
	  (echo "PGHOST, PGPORT, PGUSER, and PGDATABASE must name a disposable PG16 v26 database" >&2; exit 2)
	@test -n "$$W2CPAY_TEST_POSTGRES_PASSWORD" || \
	  (echo "W2CPAY_TEST_POSTGRES_PASSWORD is required" >&2; exit 2)
	@echo "WARNING: SQL027 persists fixed fixtures; never point this target at production or a restore candidate."
	PGPASSWORD="$$W2CPAY_TEST_POSTGRES_PASSWORD" psql -X --set=ON_ERROR_STOP=1 \
	  --host="$$PGHOST" --port="$$PGPORT" --username="$$PGUSER" \
	  --dbname="$$PGDATABASE" --file=tests/sql/027_chain_discovery_security.sql

test-tron-dual-source-discovery:
	@test -n "$$PGHOST" -a -n "$$PGPORT" -a -n "$$PGUSER" -a -n "$$PGDATABASE" || \
	  (echo "PGHOST, PGPORT, PGUSER, and PGDATABASE must name a disposable PG16 clean-v27 database" >&2; exit 2)
	@test -n "$$W2CPAY_TEST_POSTGRES_PASSWORD" || \
	  (echo "W2CPAY_TEST_POSTGRES_PASSWORD is required" >&2; exit 2)
	@echo "WARNING: SQL029 persists fixed dual-source fixtures; never point this target at production or a restore candidate."
	PGPASSWORD="$$W2CPAY_TEST_POSTGRES_PASSWORD" psql -X --set=ON_ERROR_STOP=1 \
	  --host="$$PGHOST" --port="$$PGPORT" --username="$$PGUSER" \
	  --dbname="$$PGDATABASE" --file=tests/sql/029_tron_dual_source_discovery_security.sql

test-finalized-payment-matcher:
	@test -n "$$PGHOST" -a -n "$$PGPORT" -a -n "$$PGUSER" -a -n "$$PGDATABASE" || \
	  (echo "PGHOST, PGPORT, PGUSER, and PGDATABASE must name a disposable PG16 clean-v28 database" >&2; exit 2)
	@test -n "$$W2CPAY_TEST_POSTGRES_PASSWORD" || \
	  (echo "W2CPAY_TEST_POSTGRES_PASSWORD is required" >&2; exit 2)
	@echo "WARNING: SQL031 persists fixed Matcher fixtures; never point this target at production or a restore candidate."
	PGPASSWORD="$$W2CPAY_TEST_POSTGRES_PASSWORD" psql -X --set=ON_ERROR_STOP=1 \
	  --host="$$PGHOST" --port="$$PGPORT" --username="$$PGUSER" \
	  --dbname="$$PGDATABASE" --file=tests/sql/031_finalized_payment_matcher_security.sql

test-finalized-payment-matcher-concurrency:
	@echo "WARNING: this persists fixed Matcher fixtures; use only a disposable PG16 clean-v28 database."
	W2CPAY_TEST_WORKSPACE="$${W2CPAY_TEST_WORKSPACE:-$$(pwd)}" \
	  sh tests/sql/033_finalized_payment_matcher_concurrency.sh

test-matcher-deployment:
	bash tests/deploy/006_restore_v28_matcher_gate.sh

test-reconciler-deployment:
	bash tests/deploy/007_v29_reconciler_runtime_gate.sh

scripts-permissions:
	chmod 0755 deploy/scripts/*.sh deploy/nginx/entrypoint.sh deploy/redis/entrypoint.sh deploy/redis/healthcheck.sh deploy/postgres/*.sh tests/deploy/*.sh tests/sql/*.sh
