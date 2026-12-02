-- Destructive rollback. Run only after every later migration has been reverted.

DROP ROLE IF EXISTS w2cpay_backup;
DROP ROLE IF EXISTS w2cpay_readonly;
DROP ROLE IF EXISTS w2cpay_rate_ingestor;
DROP ROLE IF EXISTS w2cpay_worker;
DROP ROLE IF EXISTS w2cpay_watcher;
DROP ROLE IF EXISTS w2cpay_api;
DROP ROLE IF EXISTS w2cpay_state_owner;
DROP ROLE IF EXISTS w2cpay_table_owner;
