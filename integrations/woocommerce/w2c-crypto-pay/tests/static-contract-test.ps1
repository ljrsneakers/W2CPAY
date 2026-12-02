$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$client = Get-Content -Raw (Join-Path $root 'includes/class-w2cpay-api-client.php')
$signature = Get-Content -Raw (Join-Path $root 'includes/class-w2cpay-signature.php')
$gateway = Get-Content -Raw (Join-Path $root 'includes/class-wc-gateway-w2cpay.php')
$receiver = Get-Content -Raw (Join-Path $root 'includes/class-w2cpay-webhook-controller.php')
$main = Get-Content -Raw (Join-Path $root 'w2c-crypto-pay.php')
$required = @(
    @{ Text = $client; Pattern = "base64_encode(random_bytes(32))" },
    @{ Text = $client; Pattern = "'v1=' . W2CPay_Signature::api" },
    @{ Text = $signature; Pattern = "preg_match('/^[A-Za-z0-9_-]{43}$/D', `$secret)" },
    @{ Text = $signature; Pattern = "strlen(`$raw_secret) !== 32" },
    @{ Text = $signature; Pattern = "base64_encode(`$raw_secret)" },
    @{ Text = $gateway; Pattern = 'W2CPay_Signature::valid_webhook_secret' },
    @{ Text = $gateway; Pattern = "'pricing'=>[" },
    @{ Text = $gateway; Pattern = "'payment_method'=>['network'=>`$network, 'asset'=>`$asset]" },
    @{ Text = $gateway; Pattern = "`$network !== 'TRON' || `$asset !== 'USDT'" },
    @{ Text = $receiver; Pattern = 'START TRANSACTION' },
    @{ Text = $receiver; Pattern = 'PRIMARY KEY  (delivery_id)' },
    @{ Text = $receiver; Pattern = "self::table('webhook_events')" },
    @{ Text = $receiver; Pattern = 'PRIMARY KEY  (event_id)' },
    @{ Text = $receiver; Pattern = 'KEY ix_event (event_id)' },
    @{ Text = $receiver; Pattern = 'ENGINE=InnoDB' },
    @{ Text = $receiver; Pattern = 'lease_token varchar(64)' },
    @{ Text = $receiver; Pattern = 'WHERE delivery_id=%s FOR UPDATE' },
    @{ Text = $receiver; Pattern = 'AND lease_token=%s' },
    @{ Text = $receiver; Pattern = 'function queue_sweep()' },
    @{ Text = $receiver; Pattern = "as_schedule_single_action(`$when,`$hook,`$args,'w2cpay',true)" },
    @{ Text = $receiver; Pattern = "`$data['invoice_version']" },
    @{ Text = $receiver; Pattern = 'MAX_SAFE_INTEGER = 9007199254740991' },
    @{ Text = $receiver; Pattern = 'self::valid_invoice_version($version)' },
    @{ Text = $receiver; Pattern = "`$topKeys!==['created_at','data','id','type']" },
    @{ Text = $receiver; Pattern = "preg_match('/^evt_[0-9a-f]{32}$/D',`$eventId)" },
    @{ Text = $receiver; Pattern = "preg_match('/^whd_[0-9a-f]{32}$/D',`$deliveryId)" },
    @{ Text = $receiver; Pattern = "['x_w2cpay_delivery']" },
    @{ Text = $receiver; Pattern = "['x_w2cpay_signature']" },
    @{ Text = $receiver; Pattern = 'trim($values[0]) !== $values[0]' },
    @{ Text = $receiver; Pattern = "preg_match('/[\x00-\x1f\x7f]/', `$values[0])" },
    @{ Text = $receiver; Pattern = "`$wireSecretVersion===`$currentVersion" },
    @{ Text = $receiver; Pattern = "`$type==='payment.paid'" },
    @{ Text = $receiver; Pattern = "`$paymentStatus!=='PAID'" },
    @{ Text = $receiver; Pattern = "`$fundingOutcome!=='EXACT'" },
    @{ Text = $receiver; Pattern = "`$projection['payment_status']!=='PAID'" },
    @{ Text = $receiver; Pattern = "`$result==='ACCEPTED'" },
    @{ Text = $receiver; Pattern = "SET state='BLOCKED'" },
    @{ Text = $receiver; Pattern = "projection['invoice_version']" },
    @{ Text = $receiver; Pattern = 'w2cpay_retry_fulfillment_ack' },
    @{ Text = $receiver; Pattern = "'delivery_disposition'=>'DELIVERY_REPLAY'" },
    @{ Text = $receiver; Pattern = "'delivery_disposition'=>'EVENT_REPLAY'" },
    @{ Text = $receiver; Pattern = "'_w2cpay_external_order_id'" },
    @{ Text = $receiver; Pattern = 'command_local_status_allows_hold' },
    @{ Text = $receiver; Pattern = "['pending','on-hold']" },
    @{ Text = $receiver; Pattern = 'database row-count invariant failed' },
    @{ Text = $receiver; Pattern = 'ever_claimed tinyint(1) NOT NULL DEFAULT 0' },
    @{ Text = $receiver; Pattern = "in_array(`$reason,['INVALID_PAID_FACTS','VERSION_CONFLICT'],true)" },
    @{ Text = $receiver; Pattern = "state IN('READY','PENDING')" },
    @{ Text = $receiver; Pattern = 'AND ever_claimed=0' },
    @{ Text = $gateway; Pattern = "update_meta_data('_w2cpay_external_order_id',`$external)" },
    @{ Text = $main; Pattern = "add_action('w2cpay_process_command'" }
    @{ Text = $main; Pattern = "add_action('plugins_loaded','w2cpay_wc_load_gateway',20)" },
    @{ Text = $main; Pattern = "class_exists('WC_Payment_Gateway')" },
    @{ Text = $main; Pattern = "register_activation_hook(__FILE__, ['W2CPay_Webhook_Controller', 'install'])" }
)
foreach ($check in $required) {
    if (-not $check.Text.Contains($check.Pattern)) { throw "Missing security contract: $($check.Pattern)" }
}
if ($gateway.Contains("'order_id'=>`$external, 'amount'=>") -or
    $gateway.Contains("'currency'=>strtoupper(`$order->get_currency()), 'network'=>")) {
    throw 'WooCommerce gateway uses the rejected legacy top-level payment-intent contract.'
}
if ($gateway.Contains("'return_url'=>`$this->get_return_url(`$order)")) {
    throw 'WooCommerce per-order return URL cannot bypass the Store exact return-URL policy.'
}
if ($receiver.Contains("receive(WP_REST_Request") -and $receiver.Contains("payment_complete(")) {
    throw 'Webhook request path must not call WooCommerce payment_complete directly.'
}
if ($receiver.Contains("filter_var(`$data['invoice_version']??null,FILTER_VALIDATE_INT)")) {
    throw 'Webhook invoice_version must remain a JSON integer and cannot use coercive filter validation.'
}
if ($receiver.Contains('INSERT IGNORE') -or $receiver.Contains('REPLACE INTO')) {
    throw 'Webhook persistence cannot silently suppress uniqueness or write failures.'
}
if ($receiver.Contains('UNIQUE KEY uq_event(event_id)')) {
    throw 'Delivery Inbox must allow a new Delivery for the same immutable Event.'
}
if ($receiver.Contains("|| `$result==='REJECTED'")) {
    throw 'A rejected or stale event cannot fence a newer accepted PAID command.'
}
if ($receiver.Contains("(?:dlv|whd)") -or $receiver.Contains("^dlv_")) {
    throw 'Webhook receiver must accept only canonical whd_ plus 32 lowercase hexadecimal Delivery IDs.'
}
if ($signature.Contains('strlen($secret) !== 32')) {
    throw 'Webhook verification must decode the disclosed canonical base64url Secret instead of treating it as raw bytes.'
}
if ($receiver.Contains("update_status('processing'") -or $receiver.Contains("update_status('completed'")) {
    throw 'Payment confirmation must not trigger automatic WooCommerce fulfillment statuses.'
}
$phpTests = Get-ChildItem -File (Join-Path $root 'tests') -Filter '*.php' | ForEach-Object { Get-Content -Raw $_.FullName }
foreach ($phpTest in $phpTests) {
    if ($phpTest -match '(?m)(?<![A-Za-z0-9_])assert\s*\(') {
        throw 'PHP tests must use explicit failures because runtime assertions may be disabled.'
    }
}
$beforeLoader=($main -split 'function w2cpay_wc_load_gateway',2)[0]
if ($beforeLoader.Contains("includes/class-wc-gateway-w2cpay.php")) {
    throw 'Gateway class must not be required before WC_Payment_Gateway exists.'
}
Write-Output 'WooCommerce static security contract: PASS'
