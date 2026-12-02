[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$sourceRoot = Join-Path $root 'internal\finalityauthoritysql'

function Write-Utf8NoBom {
  param([string]$Path, [string]$Value)
  [System.IO.File]::WriteAllText(
    $Path,
    $Value.Replace("`r`n", "`n").Replace("`r", "`n"),
    [System.Text.UTF8Encoding]::new($false)
  )
}

$ledgerCandidatePath = Join-Path $root 'tests\candidates\finality_anchor_exact_ledger_pg_v2\candidate.sql'
$ledgerCandidate = [System.IO.File]::ReadAllText($ledgerCandidatePath)
$ledgerStartMarker = 'SET ROLE w2cpay_fa_exact_pg_v2_owner;'
$ledgerEndMarker = '-- Owner-only fixture rows. Production provisioning is intentionally absent.'
$ledgerStart = $ledgerCandidate.IndexOf($ledgerStartMarker, [System.StringComparison]::Ordinal)
$ledgerEnd = $ledgerCandidate.IndexOf($ledgerEndMarker, [System.StringComparison]::Ordinal)
if ($ledgerStart -lt 0 -or $ledgerEnd -le $ledgerStart) {
  throw 'exact-ledger candidate source markers drifted'
}
$ledgerBody = $ledgerCandidate.Substring($ledgerStart, $ledgerEnd - $ledgerStart)
$ledgerBody = $ledgerBody.Replace(
  'SET ROLE w2cpay_fa_exact_pg_v2_owner;',
  'SET LOCAL ROLE w2cpay_fa_exact_pg_v2_owner;'
).Replace(
  'SET search_path = w2cpay_finality_anchor_exact_ledger_pg_v2, pg_catalog;',
  'SET LOCAL search_path = w2cpay_finality_anchor_exact_ledger_pg_v2, pg_catalog;'
)
$ledgerPreamble = @'
-- Schema56 source unit: exact-result ledger owner authority.
-- Generated from the reviewed PG16 candidate core. It installs no fixture,
-- runtime binding, credential, or runtime grant.

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

DO $exact_ledger_owner$
BEGIN
  IF pg_catalog.to_regrole('w2cpay_fa_exact_pg_v2_owner') IS NULL THEN
    CREATE ROLE w2cpay_fa_exact_pg_v2_owner
      NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
  END IF;
  IF pg_catalog.to_regnamespace('w2cpay_finality_anchor_exact_ledger_pg_v2') IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 exact-ledger namespace already exists';
  END IF;
END
$exact_ledger_owner$;

ALTER ROLE w2cpay_fa_exact_pg_v2_owner SET search_path = pg_catalog;
CREATE SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  AUTHORIZATION w2cpay_fa_exact_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;

'@
$ledgerPostamble = @'

REVOKE ALL ON ALL TABLES IN SCHEMA
  w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA
  w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA
  w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
RESET ROLE;
'@
Write-Utf8NoBom -Path (Join-Path $sourceRoot 'schema56_exact_ledger_v2.sql') `
  -Value ($ledgerPreamble + $ledgerBody + $ledgerPostamble)

$admissionCandidatePath = Join-Path $root 'tests\candidates\finality_anchor_witness_admission_pg_v2\store_authority_candidate.sql'
$admissionBody = [System.IO.File]::ReadAllText($admissionCandidatePath)
$admissionBody = $admissionBody.Replace("\set ON_ERROR_STOP on`r`n`r`n", '')
$admissionBody = $admissionBody.Replace("\set ON_ERROR_STOP on`n`n", '')
$admissionBody = $admissionBody.Replace(
  "-- Add-on for the future Go admission Store. Load exact-ledger-pg-v2 and the`r`n-- admission candidate first. This grants no LOGIN role or Workflow authority.`r`n",
  "-- Exact-ledger and Admission owner relations must already be installed.`r`n"
).Replace(
  "-- Add-on for the future Go admission Store. Load exact-ledger-pg-v2 and the`n-- admission candidate first. This grants no LOGIN role or Workflow authority.`n",
  "-- Exact-ledger and Admission owner relations must already be installed.`n"
).Replace(
  "exact-ledger and admission candidates must be installed first",
  "Schema56 exact-ledger and Admission owner sources must be installed first"
)
$admissionBody = $admissionBody.Replace(
  'w2cpay_fa_witness_admission_pg_v2_owner',
  'w2cpay_fa_admission_owner'
).Replace(
  'w2cpay_fa_witness_admission_pg_v2_runtime_a',
  'w2cpay_fa_admission_login'
).Replace(
  'SET ROLE w2cpay_fa_exact_pg_v2_owner;',
  'SET LOCAL ROLE w2cpay_fa_exact_pg_v2_owner;'
).Replace(
  'SET ROLE w2cpay_fa_admission_owner;',
  'SET LOCAL ROLE w2cpay_fa_admission_owner;'
)
$admissionGrant = @'
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  TO w2cpay_fa_admission_login;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(text,text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamptz,timestamptz
  ) TO w2cpay_fa_admission_login;
'@
$admissionBody = $admissionBody.Replace(
  $admissionGrant,
  "-- Schema56 keeps the Admission runtime entries owner-only.`n"
)
$admissionResolverGrant = @'
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(text,text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,text
  ) TO w2cpay_fa_admission_login;
'@
$admissionBody = $admissionBody.Replace(
  $admissionResolverGrant,
  "-- Schema56 keeps the Admission resolver entries owner-only.`n"
)
$admissionHeader = @'
-- Schema56 source unit: Admission runtime facade and exact-ledger composition.
-- The reviewed SECURITY DEFINER entries are installed owner-only; Schema57
-- grants their exact runtime surface after the old writer is unusable.

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

'@
Write-Utf8NoBom -Path (Join-Path $sourceRoot 'schema56_admission_runtime_v2.sql') `
  -Value ($admissionHeader + $admissionBody)

Write-Output 'GENERATED_FINALITY_AUTHORITY_RUNTIME_SOURCES=2'
