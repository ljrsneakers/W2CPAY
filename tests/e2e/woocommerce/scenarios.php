<?php
defined('ABSPATH') || exit(1);

function w2c_e2e_fail(string $message): never {
    fwrite(STDERR,"WooCommerce receiver E2E FAIL: {$message}\n");
    exit(90);
}
function w2c_e2e_require(bool $condition,string $message): void {
    if (!$condition) w2c_e2e_fail($message);
}
function w2c_e2e_query(string $sql): int {
    global $wpdb;
    $result=$wpdb->query($sql);
    if ($result===false) w2c_e2e_fail('database query failed: '.$wpdb->last_error);
    return is_int($result)?$result:0;
}
function w2c_e2e_scalar(string $sql): string {
    global $wpdb;
    $value=$wpdb->get_var($sql);
    if ($wpdb->last_error!=='') w2c_e2e_fail('database read failed: '.$wpdb->last_error);
    return $value===null?'':(string)$value;
}
function w2c_e2e_invoice(int $sequence): string {
    $alphabet='0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    w2c_e2e_require($sequence>=0 && $sequence<strlen($alphabet),'invoice sequence range');
    return 'inv_'.substr('01ARZ3NDEKTSV4RRFFQ69G5FAV',0,25).$alphabet[$sequence];
}
function w2c_e2e_wire_id(string $prefix,int $sequence): string {
    return $prefix.str_pad(dechex($sequence),32,'0',STR_PAD_LEFT);
}
function w2c_e2e_create_order(string $invoice): WC_Order {
    $order=wc_create_order(['status'=>'pending','created_via'=>'w2cpay-receiver-e2e']);
    w2c_e2e_require($order instanceof WC_Order,'order creation');
    $order->set_payment_method('w2c_crypto_pay');
    $order->set_payment_method_title('USDT (TRC20) E2E');
    $saved=(int)$order->save();
    w2c_e2e_require($saved>0,'initial order save');
    $external='wc_'.get_current_blog_id().'_'.$saved;
    $order->update_meta_data('_w2cpay_invoice_no',$invoice);
    $order->update_meta_data('_w2cpay_external_order_id',$external);
    w2c_e2e_require((int)$order->save()===$saved,'order binding save');
    return $order;
}
/** @return array{status:int,json:?array,body:string} */
function w2c_e2e_send(WC_Order $order,string $invoice,string $eventType,string $deliveryId,int $eventSequence,
    mixed $invoiceVersion,string $paymentStatus,string $fundingOutcome,array $options=[]): array {
    $eventId=$options['event_id']??w2c_e2e_wire_id('evt_',$eventSequence);
    $external=$options['external_order_id']??(string)$order->get_meta('_w2cpay_external_order_id',true);
    $createdAt=$options['created_at']??'2026-08-04T12:34:56.123456Z';
    $envelope=['id'=>$eventId,'type'=>$eventType,'created_at'=>$createdAt,'data'=>[
        'invoice_no'=>$invoice,'invoice_version'=>$invoiceVersion,'order_id'=>$external,
        'status'=>$paymentStatus,'funding_outcome'=>$fundingOutcome,
    ]];
    if (($options['extra_top_level']??false)===true) $envelope['schema56_guess']='forbidden';
    $body=wp_json_encode($envelope,JSON_UNESCAPED_SLASHES);
    w2c_e2e_require(is_string($body),'event JSON encoding');
    $timestamp=$options['timestamp']??(string)time();
    $secretVersion=$options['secret_version']??'1';
    $webhookVersion=$options['webhook_version']??'2026-07-28';
    $rawSecret='0123456789abcdef0123456789abcdef';
    $signature='v1='.hash_hmac('sha256',$timestamp.'.'.$body,$rawSecret);
    // The fixture intentionally keeps WordPress's default plain permalink
    // mode, so use the canonical rest_route query entry point.
    $response=wp_remote_post('http://wordpress/?rest_route=/w2cpay/v1/webhook',[
        'timeout'=>15,'redirection'=>0,'body'=>$body,
        'headers'=>[
            'Content-Type'=>'application/json','X-W2CPay-Event'=>$eventType,
            'X-W2CPay-Delivery'=>$deliveryId,'X-W2CPay-Timestamp'=>$timestamp,
            'X-W2CPay-Signature'=>$signature,'X-W2CPay-Webhook-Version'=>$webhookVersion,
            'X-W2CPay-Secret-Version'=>$secretVersion,
        ],
    ]);
    if (is_wp_error($response)) w2c_e2e_fail('HTTP request failed: '.$response->get_error_message());
    $responseBody=(string)wp_remote_retrieve_body($response);
    $decoded=json_decode($responseBody,true);
    return ['status'=>(int)wp_remote_retrieve_response_code($response),'json'=>is_array($decoded)?$decoded:null,'body'=>$responseBody];
}
function w2c_e2e_expect_response(array $response,int $status,?string $processing=null,?string $disposition=null,?string $error=null): void {
    w2c_e2e_require($response['status']===$status,"HTTP {$status}, got {$response['status']} body={$response['body']}");
    w2c_e2e_require(is_array($response['json']),'JSON response body: '.$response['body']);
    if ($processing!==null) w2c_e2e_require(($response['json']['processing_result']??null)===$processing,'processing_result '.$processing);
    if ($disposition!==null) w2c_e2e_require(($response['json']['delivery_disposition']??null)===$disposition,'delivery_disposition '.$disposition);
    if ($error!==null) w2c_e2e_require(($response['json']['error']['code']??null)===$error,'error code '.$error);
}
function w2c_e2e_count(string $suffix,string $invoice): int {
    global $wpdb;
    $table=$wpdb->prefix.'w2cpay_'.$suffix;
    if ($suffix==='ack_outbox') {
        return (int)w2c_e2e_scalar($wpdb->prepare("SELECT COUNT(*) FROM `$table`
          WHERE JSON_UNQUOTE(JSON_EXTRACT(payload,'$.invoice_no'))=%s",$invoice));
    }
    return (int)w2c_e2e_scalar($wpdb->prepare("SELECT COUNT(*) FROM `$table` WHERE invoice_no=%s",$invoice));
}
function w2c_e2e_command_state(string $invoice,string $action): string {
    global $wpdb;
    $table=$wpdb->prefix.'w2cpay_commands';
    return w2c_e2e_scalar($wpdb->prepare("SELECT state FROM `$table` WHERE invoice_no=%s AND action=%s ORDER BY created_at LIMIT 1",$invoice,$action));
}
function w2c_e2e_reload_order(int $id): WC_Order {
    wp_cache_flush();
    $order=wc_get_order($id);
    w2c_e2e_require($order instanceof WC_Order,'reload order '.$id);
    return $order;
}

global $wpdb;
$inbox=$wpdb->prefix.'w2cpay_webhook_inbox';
$events=$wpdb->prefix.'w2cpay_webhook_events';
$projection=$wpdb->prefix.'w2cpay_invoice_projection';
$commands=$wpdb->prefix.'w2cpay_commands';
$acks=$wpdb->prefix.'w2cpay_ack_outbox';

// Exercise the in-place legacy index upgrade before any duplicate Event rows
// exist. install() must not publish its schema version until the Event table,
// order-binding columns and non-unique Inbox event index are verified.
w2c_e2e_query("ALTER TABLE `$inbox` DROP INDEX `ix_event`, ADD UNIQUE KEY `uq_event` (`event_id`)");
delete_option('w2cpay_wc_schema_version');
W2CPay_Webhook_Controller::install();
w2c_e2e_require((int)w2c_e2e_scalar("SELECT COUNT(*) FROM information_schema.statistics
  WHERE table_schema=DATABASE() AND table_name='".esc_sql($inbox)."' AND index_name='uq_event'")===0,'legacy unique Event index removed');
w2c_e2e_require((int)w2c_e2e_scalar("SELECT COUNT(*) FROM information_schema.statistics
  WHERE table_schema=DATABASE() AND table_name='".esc_sql($inbox)."' AND index_name='ix_event'")>0,'non-unique Event index installed');

// Delivery replay reuses the original Inbox/ACK; Event replay with a new
// Delivery gets its own durable Inbox row and a DUPLICATE ACK.
$invoice=w2c_e2e_invoice(0); $order=w2c_e2e_create_order($invoice);
$d1=w2c_e2e_wire_id('whd_',1); $d2=w2c_e2e_wire_id('whd_',2);
$first=w2c_e2e_send($order,$invoice,'payment.paid',$d1,1,4,'PAID','EXACT');
w2c_e2e_expect_response($first,200,'ACCEPTED','NEW');
$deliveryReplay=w2c_e2e_send($order,$invoice,'payment.paid',$d1,1,4,'PAID','EXACT');
w2c_e2e_expect_response($deliveryReplay,200,'ACCEPTED','DELIVERY_REPLAY');
$eventReplay=w2c_e2e_send($order,$invoice,'payment.paid',$d2,1,4,'PAID','EXACT');
w2c_e2e_expect_response($eventReplay,200,'DUPLICATE','EVENT_REPLAY');
w2c_e2e_require(w2c_e2e_count('webhook_inbox',$invoice)===2,'two Delivery Inbox rows');
w2c_e2e_require(w2c_e2e_count('webhook_events',$invoice)===1,'one immutable Event row');
w2c_e2e_require((int)w2c_e2e_scalar($wpdb->prepare("SELECT COUNT(*) FROM `$acks` WHERE delivery_id IN(%s,%s)",$d1,$d2))===2,'two paid ACK rows');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT JSON_UNQUOTE(JSON_EXTRACT(payload,'$.processing_result')) FROM `$acks` WHERE delivery_id=%s",$d2))==='DUPLICATE','Event replay ACK result');
$deliveryConflict=w2c_e2e_send($order,$invoice,'payment.paid',$d1,2,5,'PAID','EXACT');
w2c_e2e_expect_response($deliveryConflict,409,null,null,'DELIVERY_CONFLICT');
$eventConflict=w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',3),1,5,'PAID','EXACT');
w2c_e2e_expect_response($eventConflict,409,null,null,'EVENT_CONFLICT');

// data.order_id is an authenticated value, but it is trusted only after exact
// comparison with the locally persisted immutable binding.
$invoice=w2c_e2e_invoice(1); $order=w2c_e2e_create_order($invoice);
$mismatch=w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',10),10,1,'PAID','EXACT',['external_order_id'=>'wc_1_999999999']);
w2c_e2e_expect_response($mismatch,409,null,null,'ORDER_BINDING_CONFLICT');
w2c_e2e_require(w2c_e2e_count('webhook_inbox',$invoice)===0,'order mismatch has no Inbox row');

// A lower stale paid Delivery is recorded and ACKed but cannot block the newer
// APPLIED PAID command. An invalid non-paid event is also non-authoritative.
$invoice=w2c_e2e_invoice(2); $order=w2c_e2e_create_order($invoice);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',20),20,5,'PAID','EXACT'),200,'ACCEPTED','NEW');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',21),21,4,'PAID','EXACT'),200,'REJECTED','NEW');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.partial',w2c_e2e_wire_id('whd_',23),23,6,'PAID','PARTIAL'),200,'REJECTED','NEW');
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='READY','lower stale did not block PAID');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT reason FROM `$inbox` WHERE delivery_id=%s",w2c_e2e_wire_id('whd_',21)))==='STALE_VERSION','stale reason');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT reason FROM `$inbox` WHERE delivery_id=%s",w2c_e2e_wire_id('whd_',23)))==='INVALID_EVENT_FACTS','invalid non-paid facts reason');
w2c_e2e_require(w2c_e2e_count('ack_outbox',$invoice)===2,'both paid Deliveries ACKed');

// A strictly newer APPLIED non-paid snapshot fences a pending PAID command.
$invoice=w2c_e2e_invoice(3); $order=w2c_e2e_create_order($invoice);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',30),30,4,'PAID','EXACT'),200,'ACCEPTED','NEW');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.partial',w2c_e2e_wire_id('whd_',31),31,5,'PARTIAL','PARTIAL'),200,'ACCEPTED','NEW');
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='BLOCKED','higher non-paid projection blocks pending PAID');
w2c_e2e_require(w2c_e2e_count('commands',$invoice)===1,'benign non-paid event creates no HOLD command');

// Each risk fence has an independent order/Invoice fixture so prior cases
// cannot make a later assertion pass accidentally.
$riskEvents=[
    ['payment.manual_review','MANUAL_REVIEW','EXACT'],
    ['payment.overpaid','OVERPAID','OVER'],
    ['payment.refunded','REFUNDED','EXACT'],
    ['payment.cancelled','CANCELLED','NONE'],
];
foreach ($riskEvents as $index=>$risk) {
    $invoice=w2c_e2e_invoice(4+$index); $order=w2c_e2e_create_order($invoice); $base=40+($index*3);
    w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',$base),$base,4,'PAID','EXACT'),200,'ACCEPTED','NEW');
    w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,$risk[0],w2c_e2e_wire_id('whd_',$base+1),$base+1,5,$risk[1],$risk[2]),200,'ACCEPTED','NEW');
    w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='BLOCKED',$risk[0].' blocks PAID');
    w2c_e2e_require(w2c_e2e_command_state($invoice,'HOLD')==='READY',$risk[0].' creates HOLD');
}

// Successful worker claim rechecks all current facts before setting readiness.
$invoice=w2c_e2e_invoice(8); $order=w2c_e2e_create_order($invoice); $orderId=(int)$order->get_id();
$event=w2c_e2e_wire_id('evt_',60);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',60),60,7,'PAID','EXACT',['event_id'=>$event]),200,'ACCEPTED','NEW');
W2CPay_Webhook_Controller::process_command(['event_id'=>$event]);
$fresh=w2c_e2e_reload_order($orderId);
w2c_e2e_require($fresh->get_status()==='on-hold','successful worker leaves order on-hold');
w2c_e2e_require((string)$fresh->get_meta('_w2cpay_fulfillment_ready',true)==='yes','successful worker readiness marker');
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='CLAIMED','successful command claimed');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT paid_applied FROM `$projection` WHERE invoice_no=%s",$invoice))==='1','paid projection applied once');

// Terminal, fulfilled, or locally rebound orders can never be resurrected to
// on-hold and can never gain a fulfillment-ready marker.
$blockedLocalStatuses=['cancelled','refunded','failed','processing','completed'];
foreach ($blockedLocalStatuses as $index=>$localStatus) {
    $invoice=w2c_e2e_invoice(9+$index); $order=w2c_e2e_create_order($invoice); $orderId=(int)$order->get_id(); $n=70+$index;
    $event=w2c_e2e_wire_id('evt_',$n);
    w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',$n),$n,3,'PAID','EXACT',['event_id'=>$event]),200,'ACCEPTED','NEW');
    $order->update_status($localStatus,'E2E local-state fence.');
    W2CPay_Webhook_Controller::process_command(['event_id'=>$event]);
    $fresh=w2c_e2e_reload_order($orderId);
    w2c_e2e_require($fresh->get_status()===$localStatus,$localStatus.' was not resurrected');
    w2c_e2e_require((string)$fresh->get_meta('_w2cpay_fulfillment_ready',true)==='',$localStatus.' gained no readiness marker');
    w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='BLOCKED',$localStatus.' command blocked');
}

foreach (['invoice','external'] as $index=>$mutation) {
    $invoice=w2c_e2e_invoice(14+$index); $order=w2c_e2e_create_order($invoice); $orderId=(int)$order->get_id(); $n=80+$index;
    $event=w2c_e2e_wire_id('evt_',$n);
    w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',$n),$n,3,'PAID','EXACT',['event_id'=>$event]),200,'ACCEPTED','NEW');
    $order->update_meta_data($mutation==='invoice'?'_w2cpay_invoice_no':'_w2cpay_external_order_id','mutated-binding');
    $order->save();
    W2CPay_Webhook_Controller::process_command(['event_id'=>$event]);
    $fresh=w2c_e2e_reload_order($orderId);
    w2c_e2e_require($fresh->get_status()==='pending',$mutation.' rebind did not change local status');
    w2c_e2e_require((string)$fresh->get_meta('_w2cpay_fulfillment_ready',true)==='',$mutation.' rebind gained no readiness');
    w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='BLOCKED',$mutation.' rebind command blocked');
}

// HOLD workers are subject to the same terminal-state fence as PAID workers.
foreach (['cancelled','refunded','failed'] as $index=>$localStatus) {
    $invoice=w2c_e2e_invoice(20+$index); $order=w2c_e2e_create_order($invoice); $orderId=(int)$order->get_id(); $n=85+$index;
    $event=w2c_e2e_wire_id('evt_',$n);
    w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.manual_review',w2c_e2e_wire_id('whd_',$n),$n,2,'MANUAL_REVIEW','EXACT',['event_id'=>$event]),200,'ACCEPTED','NEW');
    $order->update_status($localStatus,'E2E local-state HOLD fence.');
    W2CPay_Webhook_Controller::process_command(['event_id'=>$event]);
    $fresh=w2c_e2e_reload_order($orderId);
    w2c_e2e_require($fresh->get_status()===$localStatus,'HOLD did not resurrect '.$localStatus);
    w2c_e2e_require((string)$fresh->get_meta('_w2cpay_risk_event_id',true)==='','terminal HOLD gained no risk marker');
    w2c_e2e_require(w2c_e2e_command_state($invoice,'HOLD')==='BLOCKED','terminal HOLD command blocked');
}

// A same-version paid Event fork is not stale: it makes the current unclaimed
// fulfillment command unsafe and must fence it atomically with Inbox + ACK.
$invoice=w2c_e2e_invoice(23); $order=w2c_e2e_create_order($invoice);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',120),120,5,'PAID','EXACT'),200,'ACCEPTED','NEW');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',121),121,5,'PAID','EXACT'),200,'REJECTED','NEW');
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='BLOCKED','same-version paid fork blocks READY');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT reason FROM `$inbox` WHERE delivery_id=%s",w2c_e2e_wire_id('whd_',121)))==='VERSION_CONFLICT','same-version fork reason');
w2c_e2e_require(w2c_e2e_count('ack_outbox',$invoice)===2,'same-version fork ACK');

// A higher invalid paid fact has the same fence, while the winning Projection
// remains at its earlier valid version.
$invoice=w2c_e2e_invoice(24); $order=w2c_e2e_create_order($invoice);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',130),130,5,'PAID','EXACT'),200,'ACCEPTED','NEW');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',131),131,6,'PAID','UNDER'),200,'REJECTED','NEW');
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='BLOCKED','higher invalid paid blocks READY');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT reason FROM `$inbox` WHERE delivery_id=%s",w2c_e2e_wire_id('whd_',131)))==='INVALID_PAID_FACTS','higher invalid paid reason');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT invoice_version FROM `$projection` WHERE invoice_no=%s",$invoice))==='5','invalid paid does not replace Projection');

// PENDING is another unclaimed state and must be fenced.
$invoice=w2c_e2e_invoice(25); $order=w2c_e2e_create_order($invoice);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',140),140,5,'PAID','EXACT'),200,'ACCEPTED','NEW');
w2c_e2e_require(w2c_e2e_query($wpdb->prepare("UPDATE `$commands` SET state='PENDING' WHERE invoice_no=%s AND action='PAID' AND state='READY' AND ever_claimed=0",$invoice))===1,'prepare PENDING command');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',141),141,6,'PAID','UNDER'),200,'REJECTED','NEW');
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='BLOCKED','higher invalid paid blocks PENDING');

// Once the real worker has claimed a command, a later invalid Delivery is
// evidence only: no receiver transaction may rewrite that external-effect fact.
$invoice=w2c_e2e_invoice(26); $order=w2c_e2e_create_order($invoice); $event=w2c_e2e_wire_id('evt_',150);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',150),150,5,'PAID','EXACT',['event_id'=>$event]),200,'ACCEPTED','NEW');
W2CPay_Webhook_Controller::process_command(['event_id'=>$event]);
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='CLAIMED','worker command claimed before invalid paid');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT ever_claimed FROM `$commands` WHERE invoice_no=%s AND action='PAID'",$invoice))==='1','worker claim is durable');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',151),151,6,'PAID','UNDER'),200,'REJECTED','NEW');
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='CLAIMED','higher invalid paid does not rewrite CLAIMED');

// Explicit terminal command states and an ever-claimed READY row are immutable
// to the receiver fence as well. Each state uses a separate Invoice fixture.
foreach (['RUNNING','COMPLETED','FAILED'] as $index=>$terminalState) {
    $invoice=w2c_e2e_invoice(27+$index); $order=w2c_e2e_create_order($invoice); $n=160+($index*2);
    w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',$n),$n,5,'PAID','EXACT'),200,'ACCEPTED','NEW');
    w2c_e2e_require(w2c_e2e_query($wpdb->prepare("UPDATE `$commands` SET state=%s,ever_claimed=1 WHERE invoice_no=%s AND action='PAID' AND state='READY'",$terminalState,$invoice))===1,'prepare '.$terminalState.' command');
    w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',$n+1),$n+1,6,'PAID','UNDER'),200,'REJECTED','NEW');
    w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')===$terminalState,'invalid paid does not rewrite '.$terminalState);
}
$invoice=w2c_e2e_invoice(30); $order=w2c_e2e_create_order($invoice);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',180),180,5,'PAID','EXACT'),200,'ACCEPTED','NEW');
w2c_e2e_require(w2c_e2e_query($wpdb->prepare("UPDATE `$commands` SET ever_claimed=1 WHERE invoice_no=%s AND action='PAID' AND state='READY'",$invoice))===1,'prepare ever-claimed READY command');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',181),181,6,'PAID','UNDER'),200,'REJECTED','NEW');
w2c_e2e_require(w2c_e2e_command_state($invoice,'PAID')==='READY','invalid paid does not rewrite ever-claimed READY');
w2c_e2e_require(w2c_e2e_scalar($wpdb->prepare("SELECT ever_claimed FROM `$commands` WHERE invoice_no=%s AND action='PAID'",$invoice))==='1','ever-claimed bit preserved');

// Raw canonical integer/version checks happen before any business write.
$invoice=w2c_e2e_invoice(16); $order=w2c_e2e_create_order($invoice);
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',90),90,1,'PAID','EXACT',['timestamp'=>'01']),400,null,null,'INVALID_TIMESTAMP');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',91),91,1,'PAID','EXACT',['secret_version'=>'01']),400,null,null,'INVALID_SECRET_VERSION');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',92),92,'1','PAID','EXACT'),400,null,null,'INVALID_ENVELOPE');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',93),93,1,'PAID','EXACT',['webhook_version'=>'schema56-v2']),400,null,null,'UNSUPPORTED_VERSION');
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',94),94,1,'PAID','EXACT',['extra_top_level'=>true]),400,null,null,'ENVELOPE_MISMATCH');
$settings=get_option('woocommerce_w2c_crypto_pay_settings',[]);
$invalidSettings=$settings; $invalidSettings['webhook_secret_version']='01';
update_option('woocommerce_w2c_crypto_pay_settings',$invalidSettings);
try {
    w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',95),95,1,'PAID','EXACT'),503,null,null,'WEBHOOK_CONFIGURATION_ERROR');
} finally {
    update_option('woocommerce_w2c_crypto_pay_settings',$settings);
}
w2c_e2e_expect_response(w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',96),96,1,'PAID','EXACT',['secret_version'=>'9007199254740992']),400,null,null,'INVALID_SECRET_VERSION');
w2c_e2e_require(w2c_e2e_count('webhook_inbox',$invoice)===0,'invalid wire inputs have no Inbox rows');

// Missing projection/command/ACK persistence must make the whole HTTP
// transaction fail with 503 and leave no partial Inbox/Event/Projection fact.
$failureTables=['invoice_projection','commands','ack_outbox'];
foreach ($failureTables as $index=>$suffix) {
    $invoice=w2c_e2e_invoice(17+$index); $order=w2c_e2e_create_order($invoice); $n=100+$index;
    $table=$wpdb->prefix.'w2cpay_'.$suffix; $backup=$table.'_e2e_missing';
    w2c_e2e_query("RENAME TABLE `$table` TO `$backup`");
    try {
        $response=w2c_e2e_send($order,$invoice,'payment.paid',w2c_e2e_wire_id('whd_',$n),$n,2,'PAID','EXACT');
        w2c_e2e_expect_response($response,503,null,null,'TEMPORARY_FAILURE');
    } finally {
        w2c_e2e_query("RENAME TABLE `$backup` TO `$table`");
    }
    w2c_e2e_require(w2c_e2e_count('webhook_inbox',$invoice)===0,$suffix.' failure rolled back Inbox');
    w2c_e2e_require(w2c_e2e_count('webhook_events',$invoice)===0,$suffix.' failure rolled back Event');
    w2c_e2e_require(w2c_e2e_count('invoice_projection',$invoice)===0,$suffix.' failure rolled back Projection');
    w2c_e2e_require(w2c_e2e_count('commands',$invoice)===0,$suffix.' failure rolled back Command');
    w2c_e2e_require(w2c_e2e_count('ack_outbox',$invoice)===0,$suffix.' failure rolled back ACK');
}

echo "WooCommerce receiver HTTP/transaction/worker scenarios: PASS\n";
