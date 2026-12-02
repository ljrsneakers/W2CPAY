param(
    [Parameter(Mandatory = $true)]
    [string]$Container
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$migration = Join-Path $root 'migrations/000018_admin_tenant_create_boundary.up.sql'
$functions = @(
    'auth.create_admin_step_up_challenge(uuid,uuid,character varying,character varying,uuid,bytea,bytea,bytea,inet,integer,integer)',
    'auth.load_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet)',
    'auth.complete_admin_step_up_challenge(bytea,bytea,uuid,uuid,inet,bigint,bytea,integer)',
    'auth.consume_admin_step_up_grant(bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'
)

foreach ($function in $functions) {
    $probe = docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc "SELECT (length(pg_get_functiondef('$function'::regprocedure))-length(replace(pg_get_functiondef('$function'::regprocedure),E'\r','')))>0 AND position('invoice.resolve_no_valid_payment' IN pg_get_functiondef('$function'::regprocedure))>0"
    if ($LASTEXITCODE -ne 0 -or $probe.Trim() -ne 't') {
        throw "container is not an exact CRLF v17 fixture: $function"
    }
}

docker cp $migration "${Container}:/tmp/000018-current.sql" | Out-Null
docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -f /tmp/000018-current.sql | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'migration 18 rejected CRLF STEP_UP functions' }

foreach ($function in $functions) {
    $probe = docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc "SELECT position('is_admin_step_up_action_active' IN pg_get_functiondef('$function'::regprocedure))>0 AND position('invoice.resolve_no_valid_payment' IN pg_get_functiondef('$function'::regprocedure))=0"
    if ($LASTEXITCODE -ne 0 -or $probe.Trim() -ne 't') {
        throw "STEP_UP registry rewrite postcondition failed: $function"
    }
}

Write-Output 'STEP_UP registry CRLF migration regression: PASS'
