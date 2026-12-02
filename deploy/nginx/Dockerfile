ARG NGINX_UNPRIVILEGED_IMAGE=nginxinc/nginx-unprivileged:1.30.4-alpine3.24
FROM ${NGINX_UNPRIVILEGED_IMAGE}

USER root
RUN apk add --no-cache openssl wget
COPY --chown=101:101 deploy/nginx/nginx.conf /etc/nginx/conf.d/default.conf
COPY --chown=101:101 deploy/nginx/entrypoint.sh /usr/local/bin/w2cpay-nginx-entrypoint
RUN chmod 0555 /usr/local/bin/w2cpay-nginx-entrypoint \
    && mkdir -p /run/w2cpay-tls \
    && chown 101:101 /run/w2cpay-tls \
    && chmod 0700 /run/w2cpay-tls

USER 101:101
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/w2cpay-nginx-entrypoint"]
CMD ["nginx", "-g", "daemon off;"]
