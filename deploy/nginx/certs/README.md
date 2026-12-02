# TLS certificates

Production must mount either:

- `tls.crt` and `tls.key`; or
- Let's Encrypt-style `fullchain.pem` and `privkey.pem`.

The files must be readable by container UID/GID `101:101`. Do not commit private
keys. If no readable certificate is present, nginx fails closed in `production`
and `staging`. Only `development` and `test` may create a one-day ephemeral
self-signed certificate, regenerated whenever the container restarts.

Set `W2CPAY_PUBLIC_BIND=0.0.0.0` only on a production host protected by its
firewall. Permit inbound TCP 80/443 and keep PostgreSQL, Redis, API, worker, and
watcher ports unpublished.

