ARG REDIS_BASE_IMAGE=redis:7.2.15-alpine3.21
FROM ${REDIS_BASE_IMAGE}

COPY --chown=redis:redis deploy/redis/entrypoint.sh /usr/local/bin/w2cpay-redis-entrypoint
COPY --chown=redis:redis deploy/redis/healthcheck.sh /usr/local/bin/w2cpay-redis-healthcheck
RUN chmod 0555 /usr/local/bin/w2cpay-redis-entrypoint /usr/local/bin/w2cpay-redis-healthcheck

USER redis:redis
ENTRYPOINT ["/usr/local/bin/w2cpay-redis-entrypoint"]

