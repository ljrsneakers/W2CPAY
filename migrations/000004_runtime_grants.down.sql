DO $revoke_migration_table$
BEGIN
    IF to_regclass('public.schema_migrations') IS NOT NULL THEN
        EXECUTE 'REVOKE SELECT ON TABLE public.schema_migrations FROM w2cpay_backup';
    END IF;
END
$revoke_migration_table$;
REVOKE USAGE ON SCHEMA public FROM w2cpay_backup;
REVOKE EXECUTE ON FUNCTION infra.uuid_v7()
    FROM w2cpay_state_owner, w2cpay_api, w2cpay_watcher;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner
    IN SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    REVOKE SELECT ON TABLES FROM w2cpay_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner
    IN SCHEMA auth, merchant, pricing, wallet, payments, chain, infra, audit
    REVOKE SELECT ON SEQUENCES FROM w2cpay_backup;

REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA
    auth, merchant, pricing, wallet, payments, chain, infra, audit
    FROM w2cpay_backup;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA
    auth, merchant, pricing, wallet, payments, chain, infra, audit
    FROM w2cpay_api, w2cpay_watcher, w2cpay_worker,
         w2cpay_readonly, w2cpay_backup;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA
    auth, merchant, pricing, wallet, payments, chain, infra, audit
    FROM w2cpay_api, w2cpay_watcher, w2cpay_worker,
         w2cpay_readonly, w2cpay_backup;
REVOKE USAGE ON SCHEMA
    auth, merchant, pricing, wallet, payments, chain, infra, audit
    FROM w2cpay_api, w2cpay_watcher, w2cpay_worker,
         w2cpay_readonly, w2cpay_backup;
