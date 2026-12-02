[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:W2CPAY_RUN_EXACT_PAID_AUTHORITY_MONEY_PREFIX_A20_CANDIDATE -ne
    'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_AUTHORITY_MONEY_PREFIX_PG16_FIXTURE') {
  throw 'explicit disposable exact-paid authority-money-prefix A20 Schema54 candidate opt-in required'
}

& (Join-Path $PSScriptRoot '..\finality_authority_exact_paid_complete_money_prefix_pg_a19\run.ps1')
