# Requires Docker BuildKit for cache mounts.

ARG GO_BUILD_IMAGE=golang:1.26.5-alpine3.24
ARG APP_RUNTIME_IMAGE=alpine:3.24.1
FROM ${GO_BUILD_IMAGE} AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates git

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build \
      -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
      -o /out/api ./cmd/api && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/worker ./cmd/worker && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/rate-ingestor ./cmd/rate-ingestor && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/finality-attestor ./cmd/finality-attestor && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/finality-exact-paid-coordinator ./cmd/finality-exact-paid-coordinator && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/watcher ./cmd/watcher && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/discovery-collector ./cmd/discovery-collector && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/discovery-aggregator ./cmd/discovery-aggregator && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/discovery-promoter ./cmd/discovery-promoter && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/discovery-recovery ./cmd/discovery-recovery && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/provider-failure-drill ./cmd/provider-failure-drill && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/activation-verifier ./cmd/activation-verifier && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/activation-operations ./cmd/activation-operations && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/activation-impact ./cmd/activation-impact && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/restore-candidate ./cmd/restore-candidate && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/release-evidence ./cmd/release-evidence && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/dr-drill ./cmd/dr-drill && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/matcher ./cmd/matcher && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/reconciler ./cmd/reconciler && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/migrate ./cmd/migrate && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/w2cpayctl ./cmd/w2cpayctl

# This manifest binds a runtime image to the exact migration bytes it can
# safely verify. It is generated in the immutable build stage, never at
# container startup.
RUN set -eu; \
    migration_44_sha256="$(sha256sum migrations/000044_activation_attestation_provenance.up.sql | awk '{print $1}')"; \
    migration_45_sha256="$(sha256sum migrations/000045_activation_retroactive_impact_containment.up.sql | awk '{print $1}')"; \
    migration_46_sha256="$(sha256sum migrations/000046_restore_candidate_isolation.up.sql | awk '{print $1}')"; \
    migration_47_sha256="$(sha256sum migrations/000047_restore_manifest_v2.up.sql | awk '{print $1}')"; \
    migration_48_sha256="$(sha256sum migrations/000048_restore_capability_role_hardening.up.sql | awk '{print $1}')"; \
    migration_49_sha256="$(sha256sum migrations/000049_blocked_promotion_recovery_v2.up.sql | awk '{print $1}')"; \
    migration_50_sha256="$(sha256sum migrations/000050_restore_manifest_recovery_health.up.sql | awk '{print $1}')"; \
    migration_51_sha256="$(sha256sum migrations/000051_restore_manifest_v29_evidence_domains.up.sql | awk '{print $1}')"; \
    migration_52_sha256="$(sha256sum migrations/000052_cumulative_funding_foundation.up.sql | awk '{print $1}')"; \
    migration_53_sha256="$(sha256sum migrations/000053_cumulative_candidate_classifier.up.sql | awk '{print $1}')"; \
    migration_54_sha256="$(sha256sum migrations/000054_v3_funding_evidence_foundation.up.sql | awk '{print $1}')"; \
    migrations_tree_sha256="$(find migrations -type f -name '*.sql' | LC_ALL=C sort | while IFS= read -r file; do sha256sum "$file"; done | sha256sum | awk '{print $1}')"; \
    { \
      echo 'schema_min_version=54'; \
      echo 'schema_max_version=54'; \
      echo 'schema_lease_abi=1'; \
      echo "migration_44_sha256=${migration_44_sha256}"; \
      echo "migration_45_sha256=${migration_45_sha256}"; \
      echo "migration_46_sha256=${migration_46_sha256}"; \
      echo "migration_47_sha256=${migration_47_sha256}"; \
      echo "migration_48_sha256=${migration_48_sha256}"; \
      echo "migration_49_sha256=${migration_49_sha256}"; \
      echo "migration_50_sha256=${migration_50_sha256}"; \
      echo "migration_51_sha256=${migration_51_sha256}"; \
      echo "migration_52_sha256=${migration_52_sha256}"; \
      echo "migration_53_sha256=${migration_53_sha256}"; \
      echo "migration_54_sha256=${migration_54_sha256}"; \
      echo "migrations_tree_sha256=${migrations_tree_sha256}"; \
    } > /out/release-compatibility.env

FROM ${APP_RUNTIME_IMAGE}

RUN apk add --no-cache ca-certificates tzdata wget && \
    addgroup -S -g 10001 w2cpay && \
    adduser -S -D -H -u 10001 -G w2cpay w2cpay

WORKDIR /app
COPY --from=build --chown=10001:10001 /out/ /app/
COPY --chown=10001:10001 migrations/ /app/migrations/

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/app/api"]
