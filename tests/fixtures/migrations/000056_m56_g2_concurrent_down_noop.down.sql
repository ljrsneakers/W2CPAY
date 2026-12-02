-- Test-only reversible edge from V56 to V55 for the concurrent-down proof.
DO $noop$
BEGIN
    -- Keep the real migration operation active long enough to prove the outer
    -- advisory-lock transaction survives a deliberately tiny role-level
    -- idle_in_transaction_session_timeout.
    PERFORM pg_catalog.pg_sleep(0.25);
END
$noop$;
