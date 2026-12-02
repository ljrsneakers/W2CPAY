[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_EXACT_PAID_STORED_CONSUMED_A21_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_STORED_CONSUMED_PG16_FIXTURE') {
  throw 'explicit disposable exact-paid stored-consumed A21 Schema54 candidate opt-in required'
}

& (Join-Path $PSScriptRoot '..\finality_authority_exact_paid_complete_money_prefix_pg_a19\run.ps1')
