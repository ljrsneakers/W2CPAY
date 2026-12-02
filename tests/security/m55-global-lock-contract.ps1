$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$doc = Get-Content -Raw (Join-Path $root 'docs\security\m55-global-lock-contract.md')
$v25 = Get-Content -Raw (Join-Path $root 'migrations\000025_tron_finality_pipeline.up.sql')
$m38 = Get-Content -Raw (Join-Path $root 'migrations\000038_tron_discovery_safe_promotion.up.sql')
$m44 = Get-Content -Raw (Join-Path $root 'migrations\000044_activation_attestation_provenance.up.sql')
$m45 = Get-Content -Raw (Join-Path $root 'migrations\000045_activation_retroactive_impact_containment.up.sql')
$m52 = Get-Content -Raw (Join-Path $root 'migrations\000052_cumulative_funding_foundation.up.sql')
$schema54 = [string]::Join("`n", (Get-ChildItem (Join-Path $root 'migrations') -Filter '*.up.sql' |
    Where-Object { $_.Name -match '^0000(0[1-9]|[1-4][0-9]|5[0-4])_' } |
    Sort-Object Name | ForEach-Object { Get-Content -Raw $_.FullName }))

function Require([string]$Text, [string]$Pattern, [string]$Message) {
    if ($Text -notmatch $Pattern) { throw "M55 lock contract drift: $Message" }
}

Require $v25 'CREATE FUNCTION chain\.evaluate_chain_finality_v1' 'V25 evaluator missing'
Require $v25 'Required global lock order starts with Transaction' 'transaction-first anchor missing'
Require $v25 'ORDER BY provider_group\.id\s+FOR SHARE' 'provider-group ordered lock missing'
Require $v25 'ORDER BY provider\.id\s+FOR SHARE' 'provider ordered lock missing'
Require $v25 'ORDER BY endpoint\.id\s+FOR SHARE' 'endpoint ordered lock missing'
Require $m38 'CREATE FUNCTION chain\.commit_tron_discovery_promotion_v1' 'M38 promotion missing'
Require $m38 'chain_discovery_promotions_v1.+FOR UPDATE' 'promotion row lock missing'
Require $m38 'chain_discovery_aggregations_v3.+FOR SHARE' 'aggregation row lock missing'
Require $m44 'CREATE FUNCTION chain\.assert_activation_pair_for_money_path_v1' 'M44 activation assertion missing'
Require $m44 'bind_live_activation_provenance' 'M44 provenance trigger missing'
Require $m45 "W2CPAY_IMPACT\|'\|\|p_attestation" 'M45 advisory serialization missing'
Require $m45 'contained_paid_delivery_fence' 'delivery resurrection fence missing'
Require $m45 'contained_paid_outbox_fence' 'outbox resurrection fence missing'
Require $m52 "RAISE EXCEPTION USING ERRCODE='55000'" 'disabled matcher fail-closed gate missing'

foreach ($relation in @(
        'chain.blockchain_transactions', 'chain.chain_assets',
        'chain.chain_finality_policies', 'chain.chain_finality_decisions',
        'chain.chain_provider_groups', 'chain.chain_providers',
        'chain.chain_provider_endpoints', 'chain.chain_discovery_transaction_provenance_v1',
        'chain.chain_discovery_aggregations_v3', 'chain.chain_discovery_promotions_v1',
        'chain.chain_discovery_observations_v3', 'chain.chain_production_activation_attestations_v1',
        'chain.chain_activation_requests_v1', 'wallet.wallet_compliance_checks',
        'payments.payment_intents', 'payments.invoices',
        'payments.invoice_amount_reservations', 'payments.payment_allocations',
        'fulfillment.holds', 'webhook.deliveries', 'infra.outbox_events')) {
    if (-not $schema54.Contains($relation)) {
        throw "M55 lock contract drift: schema-54 relation $relation is absent"
    }
}

foreach ($token in @('transaction_id', 'invoice_id', 'FOR UPDATE', 'FOR SHARE',
        'SERIALIZABLE', '40001', '40P01', 'SUM(allocated_amount_atomic)',
        'contained_paid_outbox_fence', 'contained_paid_delivery_fence',
        'Outbox `PENDING`', '`PROCESSING`', '`PUBLISHED`', '`DELIVERED`',
        '`ACKNOWLEDGED`', 'There is never a second `payment.paid` event')) {
    if (-not $doc.Contains($token)) { throw "M55 lock contract drift: document token $token missing" }
}
foreach ($token in @('Manifest → Activation → Request',
        'must not be acquired again later',
        'commit without inserting any new outbox row after the hold lock',
        '(invoice_id,', 'manual_review_generation')) {
    if (-not $doc.Contains($token)) { throw "M55 lock contract drift: H1 token $token missing" }
}
if ($doc -match 'advisory namespaces acquired') {
    throw 'M55 lock contract drift: advisory locking is presented as a serializable substitute'
}
Write-Output 'M55 global lock contract source lint: PASS (not a database proof)'
