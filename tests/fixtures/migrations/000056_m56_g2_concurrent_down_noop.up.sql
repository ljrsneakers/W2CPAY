-- Test-only successor used to prove two migration Runners cannot race across
-- the irreversible V55 boundary. This file is never part of /migrations.
DO $noop$
BEGIN
    NULL;
END
$noop$;
