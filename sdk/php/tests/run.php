<?php
declare(strict_types=1);

spl_autoload_register(static function (string $class): void {
    $prefix = 'W2CPay\\';
    if (str_starts_with($class, $prefix)) {
        $name = substr($class, strlen($prefix));
        $map = ['WebhookException' => 'Webhook.php', 'VerifiedWebhook' => 'Webhook.php', 'WebhookVerifier' => 'Webhook.php',
            'HttpTransport' => 'ApiClient.php', 'CurlTransport' => 'ApiClient.php', 'ApiClient' => 'ApiClient.php',
            'ReceiverStore' => 'Receiver.php', 'ReceiverResult' => 'Receiver.php', 'Receiver' => 'Receiver.php'];
        if (isset($map[$name])) require_once dirname(__DIR__) . '/src/' . $map[$name];
    }
});

require_once dirname(__DIR__) . '/examples/PdoReceiverStore.php';

use W2CPay\ApiClient;
use W2CPay\Example\PdoReceiverStore;
use W2CPay\HttpTransport;
use W2CPay\Receiver;
use W2CPay\ReceiverStore;
use W2CPay\VerifiedWebhook;
use W2CPay\WebhookException;
use W2CPay\WebhookVerifier;

function check(bool $value, string $message): void { if (!$value) throw new RuntimeException($message); }
function rejects(callable $callback, string $message): void {
    try { $callback(); } catch (WebhookException) { return; }
    throw new RuntimeException($message);
}
function throwsAny(callable $callback, string $message): void {
    try { $callback(); } catch (Throwable) { return; }
    throw new RuntimeException($message);
}

$webhookSecretRaw = '0123456789abcdef0123456789abcdef';
$webhookSecret = rtrim(strtr(base64_encode($webhookSecretRaw), '+/', '-_'), '=');
$apiSecret = $webhookSecretRaw; // API Secret remains a direct string HMAC key.
$invoiceNo = 'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV';
$eventPaid = 'evt_00000000000000000000000000000001';
$deliveryPaid = 'whd_00000000000000000000000000000001';
$createdAt = '2026-07-28T15:20:00.000000Z';
$body = '{"id":"' . $eventPaid . '","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_no":"' . $invoiceNo . '","invoice_version":4,"order_id":"ORDER-1","status":"PAID","funding_outcome":"EXACT"}}';
$timestamp = 1785232800;
$headers = ['X-W2CPay-Event' => 'payment.paid', 'X-W2CPay-Delivery' => $deliveryPaid,
    'X-W2CPay-Timestamp' => (string)$timestamp, 'X-W2CPay-Signature' => 'v1=' . hash_hmac('sha256', $timestamp . '.' . $body, $webhookSecretRaw),
    'X-W2CPay-Webhook-Version' => '2026-07-28', 'X-W2CPay-Secret-Version' => '3'];
$verifier = new WebhookVerifier();
$verifyBody = static function (string $candidate, string $secretVersion = '3') use (
    $verifier, $webhookSecretRaw, $webhookSecret, $timestamp, $deliveryPaid
): \W2CPay\VerifiedWebhook {
    $candidateHeaders = ['X-W2CPay-Event' => 'payment.paid', 'X-W2CPay-Delivery' => $deliveryPaid,
        'X-W2CPay-Timestamp' => (string)$timestamp,
        'X-W2CPay-Signature' => 'v1=' . hash_hmac('sha256', $timestamp . '.' . $candidate, $webhookSecretRaw),
        'X-W2CPay-Webhook-Version' => '2026-07-28', 'X-W2CPay-Secret-Version' => $secretVersion];
    return $verifier->verify($candidateHeaders, $candidate,
        fn(int $version): ?string => $version === (int)$secretVersion ? $webhookSecret : null,
        $timestamp);
};
$verified = $verifier->verify($headers, $body, fn(int $v): ?string => $v === 3 ? $webhookSecret : null, $timestamp);
check($verified->invoiceVersion === 4, 'valid signature rejected');
rejects(fn() => $verifier->verify($headers, $body . ' ', fn(int $v) => $webhookSecret, $timestamp), 'raw body mutation accepted');
rejects(fn() => $verifier->verify(array_merge($headers, ['X-W2CPay-Event' => ['payment.paid', 'payment.paid']]), $body, fn(int $v) => $webhookSecret, $timestamp), 'duplicate accepted');
rejects(fn() => $verifier->verify($headers, $body, fn(int $v) => $webhookSecret, $timestamp + 301), 'stale timestamp accepted');

check(strlen($webhookSecret) === 43, 'canonical Webhook Secret fixture length drifted');
foreach ([$webhookSecretRaw, substr($webhookSecret, 0, 42), $webhookSecret . '=', $webhookSecret . 'A', '!' . substr($webhookSecret, 1), substr($webhookSecret, 0, -1) . 'Z'] as $invalidSecret) {
    rejects(fn() => $verifier->verify($headers, $body, fn(int $v) => $invalidSecret, $timestamp), 'invalid Webhook Secret encoding accepted');
}
$legacyDeliveryHeaders = array_merge($headers, ['X-W2CPay-Delivery' => 'dlv_00000000000000000000000000000001']);
rejects(fn() => $verifier->verify($legacyDeliveryHeaders, $body, fn(int $v) => $webhookSecret, $timestamp), 'legacy Delivery ID accepted');
$uppercaseEventBody = str_replace($eventPaid, 'evt_0000000000000000000000000000000A', $body);
$uppercaseEventHeaders = array_merge($headers, ['X-W2CPay-Signature' => 'v1=' . hash_hmac('sha256', $timestamp . '.' . $uppercaseEventBody, $webhookSecretRaw)]);
rejects(fn() => $verifier->verify($uppercaseEventHeaders, $uppercaseEventBody, fn(int $v) => $webhookSecret, $timestamp), 'noncanonical Event ID accepted');
$bodyWithDelivery = substr($body, 0, -1) . ',"delivery_id":"' . $deliveryPaid . '"}';
$bodyWithDeliveryHeaders = array_merge($headers, ['X-W2CPay-Signature' => 'v1=' . hash_hmac('sha256', $timestamp . '.' . $bodyWithDelivery, $webhookSecretRaw)]);
rejects(fn() => $verifier->verify($bodyWithDeliveryHeaders, $bodyWithDelivery, fn(int $v) => $webhookSecret, $timestamp), 'top-level delivery_id accepted');

$maximumVersionBody = '{"id":"evt_00000000000000000000000000000002","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":9007199254740991}}';
$maximumVersionHeaders = array_merge($headers, [
    'X-W2CPay-Signature' => 'v1=' . hash_hmac('sha256', $timestamp . '.' . $maximumVersionBody, $webhookSecretRaw),
]);
check($verifier->verify($maximumVersionHeaders, $maximumVersionBody, fn(int $v): ?string => $v === 3 ? $webhookSecret : null, $timestamp)->invoiceVersion === 9007199254740991,
    'maximum safe invoice version was rejected');

$unsafeVersionBody = '{"id":"evt_00000000000000000000000000000003","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":9007199254740992}}';
$unsafeVersionHeaders = array_merge($headers, [
    'X-W2CPay-Signature' => 'v1=' . hash_hmac('sha256', $timestamp . '.' . $unsafeVersionBody, $webhookSecretRaw),
]);
rejects(fn() => $verifier->verify($unsafeVersionHeaders, $unsafeVersionBody, fn(int $v) => $webhookSecret, $timestamp),
    'unsafe invoice version was accepted');

$sizePrefix = '{"id":"evt_00000000000000000000000000000004","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":1,"padding":"';
$sizeSuffix = '"}}';
$maximumBody = $sizePrefix . str_repeat('a', 131072 - strlen($sizePrefix . $sizeSuffix)) . $sizeSuffix;
check(strlen($maximumBody) === 131072, 'maximum webhook fixture length drifted');
$maximumHeaders = array_merge($headers, [
    'X-W2CPay-Signature' => 'v1=' . hash_hmac('sha256', $timestamp . '.' . $maximumBody, $webhookSecretRaw),
]);
check($verifier->verify($maximumHeaders, $maximumBody, fn(int $v): ?string => $v === 3 ? $webhookSecret : null, $timestamp)->invoiceVersion === 1,
    '131072-byte webhook body was rejected');

$oversizedBody = $maximumBody . ' ';
check(strlen($oversizedBody) === 131073, 'oversized webhook fixture length drifted');
$oversizedHeaders = array_merge($headers, [
    'X-W2CPay-Signature' => 'v1=' . hash_hmac('sha256', $timestamp . '.' . $oversizedBody, $webhookSecretRaw),
]);
rejects(fn() => $verifier->verify($oversizedHeaders, $oversizedBody, fn(int $v) => $webhookSecret, $timestamp),
    '131073-byte webhook body was accepted');

$exactEvent = 'evt_0000000000000000000000000000000a';
check($verifyBody('{"id":"' . $exactEvent . '","type":"payment.paid","created_at":"2026-07-28T15:20:00.1Z","data":{"invoice_version":1}}')->eventId === $exactEvent,
    'one-digit UTC fractional created_at was rejected');
foreach ([
    '{"id":"' . $exactEvent . '","type":"payment.paid","data":{"invoice_version":1}}',
    '{"id":"' . $exactEvent . '","type":"payment.paid","created_at":"' . $createdAt . '","extra":true,"data":{"invoice_version":1}}',
    '{"id":"' . $exactEvent . '","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":1,"delivery_id":"' . $deliveryPaid . '"}}',
    '{"id":"' . $exactEvent . '","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":1,"cumulative_funding_contract_version":2}}',
] as $invalidEnvelope) {
    rejects(fn() => $verifyBody($invalidEnvelope), 'invalid or future V1 envelope was accepted');
}
foreach (['2026-07-28T15:20:00Z', '2026-07-28T15:20:00.1234567Z',
    '2026-07-28T15:20:00.1+00:00', '2026-02-30T15:20:00.1Z', '0000-01-01T00:00:00.1Z'] as $invalidCreatedAt) {
    $invalidDateBody = '{"id":"' . $exactEvent . '","type":"payment.paid","created_at":"' .
        $invalidCreatedAt . '","data":{"invoice_version":1}}';
    rejects(fn() => $verifyBody($invalidDateBody), 'non-canonical created_at was accepted');
}

$duplicateBodies = [
    '{"id":"' . $exactEvent . '","id":"' . $exactEvent . '","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":1}}',
    '{"id":"' . $exactEvent . '","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":1,"invoice_version":1}}',
    '{"id":"' . $exactEvent . '","\u0069d":"' . $exactEvent . '","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":1}}',
    '{"id":"' . $exactEvent . '","type":"payment.paid","created_at":"' . $createdAt . '","data":{"invoice_version":1,"nested":{"name":"a","\u006eame":"b"}}}',
];
foreach ($duplicateBodies as $duplicateBody) {
    rejects(fn() => $verifyBody($duplicateBody), 'recursive or escaped-equivalent duplicate JSON key was accepted');
}

$maximumDepthValue = 0;
for ($depthIndex = 0; $depthIndex < 30; ++$depthIndex) {
    $maximumDepthValue = ['next' => $maximumDepthValue];
}
$maximumDepthBody = json_encode(['id' => $exactEvent, 'type' => 'payment.paid', 'created_at' => $createdAt,
    'data' => ['invoice_version' => 1, 'nested' => $maximumDepthValue]], JSON_THROW_ON_ERROR, 64);
check($verifyBody($maximumDepthBody, '4294967295')->secretVersion === 4294967295,
    'maximum JSON depth or uint32 Secret Version was rejected');
$tooDeepBody = json_encode(['id' => $exactEvent, 'type' => 'payment.paid', 'created_at' => $createdAt,
    'data' => ['invoice_version' => 1, 'nested' => ['next' => $maximumDepthValue]]], JSON_THROW_ON_ERROR, 64);
rejects(fn() => $verifyBody($tooDeepBody), 'JSON nesting above 32 containers was accepted');
rejects(fn() => $verifyBody($maximumDepthBody, '4294967296'), 'Secret Version above uint32 was accepted');

final class MemoryStore implements ReceiverStore {
    public array $deliveries=[]; public array $events=[]; public array $versions=[]; public array $projections=[]; public array $claims=[]; public array $acks=[];
    public function transaction(callable $callback): mixed { return $callback(); }
    public function claimDelivery(VerifiedWebhook $w): string {
        $i=$w->payload['data']['invoice_no']; $fact=[$w->eventId,$i,$w->invoiceVersion,$w->event,$w->rawBodySha256];
        if(isset($this->deliveries[$w->deliveryId])) { if($this->deliveries[$w->deliveryId]!==$fact) throw new WebhookException('delivery conflict'); return ReceiverStore::DELIVERY_REPLAY; }
        $ef=[$i,$w->invoiceVersion,$w->event,$w->rawBodySha256];
        if(isset($this->events[$w->eventId])&&$this->events[$w->eventId]!==$ef) throw new WebhookException('event conflict');
        $duplicate=isset($this->events[$w->eventId]); $this->events[$w->eventId]=$ef; $this->deliveries[$w->deliveryId]=$fact;
        return $duplicate?ReceiverStore::EVENT_REPLAY:ReceiverStore::DELIVERY_NEW;
    }
    public function lastInvoiceVersion(string $i): int { return $this->versions[$i] ?? 0; }
    public function applyInvoiceSnapshot(string $i,int $v,string $e,array $p): void {
        $o=$p['data']['order_id'];
        if(isset($this->projections[$i])&&$this->projections[$i]['order']!==$o) throw new WebhookException('order conflict');
        $this->versions[$i]=$v; $this->projections[$i]=['event'=>$e,'payload'=>$p,'order'=>$o];
    }
    public function claimPaidFulfillment(string $i,string $o,string $e,int $v): bool {
        if(isset($this->claims[$i])) {
            if($this->claims[$i]['order']!==$o) throw new WebhookException('order conflict');
            if($this->claims[$i]['state']==='BLOCKED'&&!$this->claims[$i]['ever_claimed']&&$this->claims[$i]['version']<$v) {
                $this->claims[$i]=['state'=>'PENDING','event'=>$e,'version'=>$v,'order'=>$o,'ever_claimed'=>false]; return true;
            }
            return false;
        }
        $this->claims[$i]=['state'=>'PENDING','event'=>$e,'version'=>$v,'order'=>$o,'ever_claimed'=>false]; return true;
    }
    public function blockPendingFulfillment(string $i,string $e,int $v): void { if(($this->claims[$i]['state']??'')==='PENDING' && $this->claims[$i]['version']<=$v) $this->claims[$i]['state']='BLOCKED'; }
    public function enqueueAcknowledgement(VerifiedWebhook $w,string $s,string $r): void {
        if(isset($this->acks[$w->deliveryId])) throw new WebhookException('ack conflict');
        $this->acks[$w->deliveryId]=[$s,$r];
    }
    public function claimNext(string $i): bool {
        $c=$this->claims[$i]??null; $p=$this->projections[$i]??null;
        if(!is_array($c)||$c['state']!=='PENDING'||$p['event']!=='payment.paid'||$p['payload']['id']!==$c['event']||$this->versions[$i]!==$c['version']) return false;
        $c['state']='RUNNING'; $c['ever_claimed']=true; $this->claims[$i]=$c; return true;
    }
}
$store = new MemoryStore(); $calls = 0; $receiver = new Receiver($store);
$first = $receiver->consume($verified, function() use (&$calls) { $calls++; });
$again = $receiver->consume($verified, function() use (&$calls) { $calls++; });
check($first->fulfillmentClaimed && $again->duplicate && $calls === 1, 'delivery was not once-only');

$deliveryConflictPayload=$verified->payload; $deliveryConflictPayload['id']='evt_00000000000000000000000000000005';
$deliveryConflict=new VerifiedWebhook('payment.paid',$deliveryPaid,'evt_00000000000000000000000000000005',4,3,hash('sha256','conflict'),$deliveryConflictPayload);
rejects(fn()=>$receiver->consume($deliveryConflict,fn()=>null),'same delivery with different payload accepted');
$eventConflictPayload=$verified->payload;
$eventConflict=new VerifiedWebhook('payment.paid','whd_00000000000000000000000000000006',$eventPaid,4,3,hash('sha256','event-conflict'),$eventConflictPayload);
rejects(fn()=>$receiver->consume($eventConflict,fn()=>null),'same event with different payload accepted');
$eventReplayPayload=$verified->payload;
$eventReplay=new VerifiedWebhook('payment.paid','whd_00000000000000000000000000000007',$eventPaid,4,3,$verified->rawBodySha256,$eventReplayPayload);
check($receiver->consume($eventReplay,fn()=>null)->duplicate,'same event fact was not deduplicated');
check($store->acks['whd_00000000000000000000000000000007'][1]==='DUPLICATE','event replay did not create delivery-scoped duplicate ACK');

$sameVersionPayload=$verified->payload; $sameVersionPayload['id']='evt_00000000000000000000000000000008';
$sameVersionDelivery='whd_00000000000000000000000000000008';
$sameVersion=new VerifiedWebhook('payment.paid',$sameVersionDelivery,'evt_00000000000000000000000000000008',4,3,hash('sha256','same-version'),$sameVersionPayload);
$sameVersionResult=$receiver->consume($sameVersion,function()use(&$calls){$calls++;});
check($sameVersionResult->processingResult==='REJECTED'&&!$sameVersionResult->fulfillmentClaimed&&$calls===1,'same invoice version conflict was not rejected');
check($store->acks[$sameVersionDelivery][1]==='REJECTED','same-version rejected ACK missing');
check($store->claims[$invoiceNo]['state']==='BLOCKED','same-version paid fork did not contain pending fulfillment');
$olderPayload = $verified->payload; $olderPayload['id']='evt_00000000000000000000000000000009'; $olderPayload['data']['invoice_version']=3;
$older = new VerifiedWebhook('payment.paid','whd_00000000000000000000000000000009','evt_00000000000000000000000000000009',3,3,hash('sha256','older'),$olderPayload);
$oldResult = $receiver->consume($older, function() use (&$calls) { $calls++; });
check(!$oldResult->snapshotApplied && !$oldResult->fulfillmentClaimed && $store->versions[$invoiceNo] === 4, 'old version regressed state');
check($calls === 1, 'stale paid event created fulfillment');
check($oldResult->processingResult==='REJECTED' && $store->acks['whd_00000000000000000000000000000009'][1]==='REJECTED', 'stale paid event was not explicitly rejected');

$riskPayload = $verified->payload; $riskPayload['id']='evt_0000000000000000000000000000000a'; $riskPayload['type']='payment.manual_review';
$riskPayload['data']['invoice_version']=5; $riskPayload['data']['status']='MANUAL_REVIEW';
$riskDelivery='whd_0000000000000000000000000000000a';
$risk = new VerifiedWebhook('payment.manual_review',$riskDelivery,'evt_0000000000000000000000000000000a',5,3,hash('sha256','risk'),$riskPayload);
$riskResult = $receiver->consume($risk, function() use (&$calls) { $calls++; });
check($riskResult->snapshotApplied && $store->claims[$invoiceNo]['state']==='BLOCKED', 'new manual review did not block pending command');
check(!$store->claimNext($invoiceNo), 'worker claimed command after risk projection');

// Even if state corruption re-opens the command, worker-side projection/event/version
// validation must fail closed rather than trusting the original PAID claim.
$store->claims[$invoiceNo]['state']='PENDING';
check(!$store->claimNext($invoiceNo), 'worker did not revalidate current projection');
check(isset($store->acks[$deliveryPaid]) && !isset($store->acks[$riskDelivery]), 'fulfillment ACK outbox event binding is invalid');

function fixtureWebhook(int $delivery, int $event, int $version, string $type, string $invoice,
    string $order, string $status, string $fundingOutcome, ?string $rawHash = null): VerifiedWebhook {
    $eventId = 'evt_' . str_pad(dechex($event), 32, '0', STR_PAD_LEFT);
    $deliveryId = 'whd_' . str_pad(dechex($delivery), 32, '0', STR_PAD_LEFT);
    $payload = ['id'=>$eventId,'type'=>$type,'data'=>['invoice_no'=>$invoice,'invoice_version'=>$version,
        'order_id'=>$order,'status'=>$status,'funding_outcome'=>$fundingOutcome]];
    return new VerifiedWebhook($type,$deliveryId,$eventId,$version,3,
        $rawHash ?? hash('sha256',json_encode($payload,JSON_THROW_ON_ERROR)),$payload);
}
function scalar(PDO $pdo, string $sql): mixed {
    $value=$pdo->query($sql);
    if(!$value instanceof PDOStatement) throw new RuntimeException('fixture query failed');
    return $value->fetchColumn();
}
function ackPayload(PDO $pdo, string $deliveryId): array {
    $statement=$pdo->prepare('SELECT payload FROM w2cpay_ack_outbox WHERE delivery_id=?');
    check($statement instanceof PDOStatement && $statement->execute([$deliveryId]),'fixture ACK query failed');
    $payload=$statement->fetchColumn();
    check(is_string($payload),'fixture ACK missing');
    return json_decode($payload,true,16,JSON_THROW_ON_ERROR);
}

// Exercise the runnable PDO implementation, not only the in-memory contract.
$pdo = new PDO('sqlite::memory:');
$pdoStore = new PdoReceiverStore($pdo);
$pdoStore->migrate();
$pdoReceiver = new Receiver($pdoStore);
$pdoCalls = 0;
$pdoPaid = fixtureWebhook(101,101,4,'payment.paid',$invoiceNo,'ORDER-PDO','PAID','EXACT');
$pdoPaidResult=$pdoReceiver->consume($pdoPaid,function()use(&$pdoCalls){$pdoCalls++;});
check($pdoPaidResult->fulfillmentClaimed&&$pdoCalls===1,'PDO initial paid command was not staged');
$originalAck=ackPayload($pdo,$pdoPaid->deliveryId);
check($originalAck['processing_result']==='ACCEPTED','PDO initial paid ACK was not accepted');

$pdoDeliveryReplay=$pdoReceiver->consume($pdoPaid,function()use(&$pdoCalls){$pdoCalls++;});
check($pdoDeliveryReplay->duplicate&&$pdoCalls===1,'PDO delivery replay repeated fulfillment');
check((int)scalar($pdo,"SELECT COUNT(*) FROM w2cpay_ack_outbox WHERE delivery_id='{$pdoPaid->deliveryId}'")===1,
    'PDO delivery replay duplicated ACK row');
check(ackPayload($pdo,$pdoPaid->deliveryId)===$originalAck,'PDO delivery replay rewrote accepted ACK');

$pdoEventReplay=new VerifiedWebhook($pdoPaid->event,'whd_00000000000000000000000000000066',
    $pdoPaid->eventId,$pdoPaid->invoiceVersion,$pdoPaid->secretVersion,$pdoPaid->rawBodySha256,$pdoPaid->payload);
$eventReplayResult=$pdoReceiver->consume($pdoEventReplay,function()use(&$pdoCalls){$pdoCalls++;});
check($eventReplayResult->duplicate&&$pdoCalls===1,'PDO event replay repeated fulfillment');
check((int)scalar($pdo,"SELECT COUNT(*) FROM w2cpay_deliveries WHERE delivery_id='{$pdoEventReplay->deliveryId}'")===1,
    'PDO event replay delivery was not persisted');
check(ackPayload($pdo,$pdoEventReplay->deliveryId)['processing_result']==='DUPLICATE',
    'PDO event replay did not persist DUPLICATE ACK');

$pdoStale=fixtureWebhook(103,103,3,'payment.paid',$invoiceNo,'ORDER-PDO','PAID','EXACT');
$staleResult=$pdoReceiver->consume($pdoStale,function()use(&$pdoCalls){$pdoCalls++;});
check($staleResult->processingResult==='REJECTED'&&!$staleResult->snapshotApplied&&$pdoCalls===1,
    'PDO stale paid was not rejected');
check(ackPayload($pdo,$pdoStale->deliveryId)['processing_result']==='REJECTED','PDO stale rejection ACK missing');

$pdoSame=fixtureWebhook(104,104,4,'payment.paid',$invoiceNo,'ORDER-PDO','PAID','EXACT');
$sameResult=$pdoReceiver->consume($pdoSame,function()use(&$pdoCalls){$pdoCalls++;});
check($sameResult->processingResult==='REJECTED'&&!$sameResult->snapshotApplied&&$pdoCalls===1,
    'PDO same-version different event was not rejected');

$pdoForged=fixtureWebhook(105,105,5,'payment.paid',$invoiceNo,'ORDER-PDO','DETECTED','PARTIAL');
$forgedResult=$pdoReceiver->consume($pdoForged,function()use(&$pdoCalls){$pdoCalls++;});
check($forgedResult->processingResult==='REJECTED'&&!$forgedResult->snapshotApplied&&!$forgedResult->fulfillmentClaimed,
    'PDO forged paid facts were applied');
check((int)scalar($pdo,"SELECT COUNT(*) FROM w2cpay_deliveries WHERE delivery_id='{$pdoForged->deliveryId}'")===1 &&
      (int)scalar($pdo,"SELECT COUNT(*) FROM w2cpay_events WHERE event_id='{$pdoForged->eventId}'")===1,
    'PDO forged paid rejection was not durably recorded');
check((int)scalar($pdo,"SELECT invoice_version FROM w2cpay_invoice_snapshots WHERE invoice_no='{$invoiceNo}'")===4,
    'PDO forged paid advanced projection');
check(ackPayload($pdo,$pdoForged->deliveryId)['processing_result']==='REJECTED','PDO forged paid rejection ACK missing');
$forgedReplay=$pdoReceiver->consume($pdoForged,function()use(&$pdoCalls){$pdoCalls++;});
check($forgedReplay->duplicate&&(int)scalar($pdo,"SELECT COUNT(*) FROM w2cpay_ack_outbox WHERE delivery_id='{$pdoForged->deliveryId}'")===1,
    'PDO forged paid delivery replay did not terminate cleanly');
$pdoForgedOutcome=fixtureWebhook(116,116,5,'payment.paid',$invoiceNo,'ORDER-PDO','PAID','PARTIAL');
$forgedOutcomeResult=$pdoReceiver->consume($pdoForgedOutcome,function()use(&$pdoCalls){$pdoCalls++;});
check($forgedOutcomeResult->processingResult==='REJECTED'&&!$forgedOutcomeResult->snapshotApplied&&
      ackPayload($pdo,$pdoForgedOutcome->deliveryId)['processing_result']==='REJECTED',
    'PDO forged paid funding outcome was not durably rejected');

// Isolated containment fixtures prove the ordering rule itself: a lower stale
// contradiction is observational, while an equal fork or a higher invalid
// PAID generation fences a command that no worker has claimed.
$forkPdo=new PDO('sqlite::memory:'); $forkStore=new PdoReceiverStore($forkPdo); $forkStore->migrate();
$forkReceiver=new Receiver($forkStore); $forkInvoice='inv_01ARZ3NDEKTSV4RRFFQ69G5FBC';
$forkReceiver->consume(fixtureWebhook(301,301,4,'payment.paid',$forkInvoice,'ORDER-FORK','PAID','EXACT'),fn()=>null);
$lowerInvalid=fixtureWebhook(302,302,3,'payment.paid',$forkInvoice,'ORDER-FORK','DETECTED','PARTIAL');
check($forkReceiver->consume($lowerInvalid,fn()=>null)->processingResult==='REJECTED' &&
      (string)scalar($forkPdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$forkInvoice}'")==='PENDING',
    'PDO lower stale paid contradiction blocked current command');
$sameFork=fixtureWebhook(303,303,4,'payment.paid',$forkInvoice,'ORDER-FORK','PAID','EXACT');
check($forkReceiver->consume($sameFork,fn()=>null)->processingResult==='REJECTED' &&
      (string)scalar($forkPdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$forkInvoice}'")==='BLOCKED',
    'PDO same-version paid fork did not contain current command');

$highPdo=new PDO('sqlite::memory:'); $highStore=new PdoReceiverStore($highPdo); $highStore->migrate();
$highReceiver=new Receiver($highStore); $highInvoice='inv_01ARZ3NDEKTSV4RRFFQ69G5FBD';
$highReceiver->consume(fixtureWebhook(304,304,4,'payment.paid',$highInvoice,'ORDER-HIGH','PAID','EXACT'),fn()=>null);
$higherInvalid=fixtureWebhook(305,305,5,'payment.paid',$highInvoice,'ORDER-HIGH','DETECTED','PARTIAL');
check($highReceiver->consume($higherInvalid,fn()=>null)->processingResult==='REJECTED' &&
      (string)scalar($highPdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$highInvoice}'")==='BLOCKED' &&
      (int)scalar($highPdo,"SELECT invoice_version FROM w2cpay_invoice_snapshots WHERE invoice_no='{$highInvoice}'")===4,
    'PDO higher invalid paid did not contain command without advancing projection');

$pdoStaleNonPaid=fixtureWebhook(106,106,3,'payment.detected',$invoiceNo,'ORDER-PDO','DETECTED','PARTIAL');
$pdoReceiver->consume($pdoStaleNonPaid,function()use(&$pdoCalls){$pdoCalls++;});
check((string)scalar($pdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$invoiceNo}'")==='BLOCKED',
    'PDO stale non-paid event rewrote an existing containment fence');

// Any newer non-paid event must block, including one outside the historical
// manual_review/refunded/overpaid list.
$pdoDetected=fixtureWebhook(107,107,5,'payment.detected',$invoiceNo,'ORDER-PDO','DETECTED','PARTIAL');
$pdoReceiver->consume($pdoDetected,function()use(&$pdoCalls){$pdoCalls++;});
check((string)scalar($pdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$invoiceNo}'")==='BLOCKED',
    'PDO newer non-paid projection did not block pending command');
check($pdoStore->claimNextFulfillment()===null,'PDO worker claimed a blocked command');

$pdoRearm=fixtureWebhook(108,108,6,'payment.paid',$invoiceNo,'ORDER-PDO','PAID','EXACT');
$rearmResult=$pdoReceiver->consume($pdoRearm,function()use(&$pdoCalls){$pdoCalls++;});
check($rearmResult->fulfillmentClaimed&&$pdoCalls===2,'PDO authoritative paid did not re-arm unclaimed blocked command');
check((string)scalar($pdo,"SELECT state||':'||event_id||':'||invoice_version FROM w2cpay_fulfillments WHERE invoice_no='{$invoiceNo}'")===
    'PENDING:'.$pdoRearm->eventId.':6','PDO re-arm did not atomically replace command facts');
$claimedRow=$pdoStore->claimNextFulfillment();
check(is_array($claimedRow)&&(string)scalar($pdo,"SELECT state||':'||ever_claimed FROM w2cpay_fulfillments WHERE invoice_no='{$invoiceNo}'")==='RUNNING:1',
    'PDO worker did not durably claim re-armed command');

$pdoAfterRunning=fixtureWebhook(109,109,7,'payment.detected',$invoiceNo,'ORDER-PDO','DETECTED','PARTIAL');
$pdoReceiver->consume($pdoAfterRunning,fn()=>null);
$pdoPaidAfterRunning=fixtureWebhook(110,110,8,'payment.paid',$invoiceNo,'ORDER-PDO','PAID','EXACT');
check(!$pdoReceiver->consume($pdoPaidAfterRunning,fn()=>null)->fulfillmentClaimed &&
      (string)scalar($pdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$invoiceNo}'")==='RUNNING',
    'PDO RUNNING command was reopened');

// Worker terminal transitions are identity-fenced API calls. Every immutable
// field and the current RUNNING state participates in the single-row update.
$completeIdentity=[$claimedRow['invoice_no'],$claimedRow['order_id'],$claimedRow['event_id'],(int)$claimedRow['invoice_version']];
foreach ([
    ['inv_01ARZ3NDEKTSV4RRFFQ69G5FZZ',$completeIdentity[1],$completeIdentity[2],$completeIdentity[3]],
    [$completeIdentity[0],'ORDER-WRONG',$completeIdentity[2],$completeIdentity[3]],
    [$completeIdentity[0],$completeIdentity[1],'evt_000000000000000000000000000000ff',$completeIdentity[3]],
    [$completeIdentity[0],$completeIdentity[1],$completeIdentity[2],$completeIdentity[3]+1],
] as $wrongIdentity) {
    throwsAny(fn()=>$pdoStore->completeFulfillment(...$wrongIdentity),
        'PDO fulfillment completion accepted a mismatched immutable identity');
}
check((string)scalar($pdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$invoiceNo}'")==='RUNNING',
    'PDO mismatched completion changed the RUNNING command');
$pdoStore->completeFulfillment(...$completeIdentity);
check((string)scalar($pdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$invoiceNo}'")==='COMPLETED',
    'PDO completion API did not transition the exact RUNNING command');
throwsAny(fn()=>$pdoStore->completeFulfillment(...$completeIdentity),
    'PDO completion API did not enforce strict single-row transition');
$pdoReceiver->consume(fixtureWebhook(111,111,9,'payment.detected',$invoiceNo,'ORDER-PDO','DETECTED','PARTIAL'),fn()=>null);
$completedPaid=fixtureWebhook(112,112,10,'payment.paid',$invoiceNo,'ORDER-PDO','PAID','EXACT');
check(!$pdoReceiver->consume($completedPaid,fn()=>null)->fulfillmentClaimed &&
      (string)scalar($pdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$invoiceNo}'")==='COMPLETED',
    'PDO COMPLETED command was reopened');

$failedPdo=new PDO('sqlite::memory:'); $failedStore=new PdoReceiverStore($failedPdo); $failedStore->migrate();
$failedReceiver=new Receiver($failedStore); $failedInvoice='inv_01ARZ3NDEKTSV4RRFFQ69G5FAY';
$failedPaid=fixtureWebhook(113,113,1,'payment.paid',$failedInvoice,'ORDER-FAILED','PAID','EXACT');
$failedReceiver->consume($failedPaid,fn()=>null);
throwsAny(fn()=>$failedStore->failFulfillment($failedInvoice,'ORDER-FAILED',$failedPaid->eventId,1),
    'PDO failure API accepted a command that was not RUNNING');
$failedRow=$failedStore->claimNextFulfillment();
check(is_array($failedRow),'PDO failed-terminal fixture was not claimed');
throwsAny(fn()=>$failedStore->failFulfillment($failedInvoice,'ORDER-FAILED',$failedPaid->eventId,2),
    'PDO failure API accepted a mismatched invoice version');
$failedStore->failFulfillment($failedRow['invoice_no'],$failedRow['order_id'],$failedRow['event_id'],(int)$failedRow['invoice_version']);
check((string)scalar($failedPdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$failedInvoice}'")==='FAILED',
    'PDO failure API did not transition the exact RUNNING command');
throwsAny(fn()=>$failedStore->completeFulfillment($failedRow['invoice_no'],$failedRow['order_id'],$failedRow['event_id'],(int)$failedRow['invoice_version']),
    'PDO terminal FAILED command was completed a second time');
$failedReceiver->consume(fixtureWebhook(114,114,2,'payment.detected',$failedInvoice,'ORDER-FAILED','DETECTED','PARTIAL'),fn()=>null);
$failedAfterPaid=fixtureWebhook(117,117,3,'payment.paid',$failedInvoice,'ORDER-FAILED','PAID','EXACT');
check(!$failedReceiver->consume($failedAfterPaid,fn()=>null)->fulfillmentClaimed &&
      (string)scalar($failedPdo,"SELECT state FROM w2cpay_fulfillments WHERE invoice_no='{$failedInvoice}'")==='FAILED',
    'PDO FAILED command was reopened');

// Snapshot order binding conflicts roll back the delivery/event claim.
$bindingConflict=fixtureWebhook(115,115,13,'payment.detected',$invoiceNo,'ORDER-OTHER','DETECTED','PARTIAL');
rejects(fn()=>$pdoReceiver->consume($bindingConflict,fn()=>null),'PDO invoice/order binding conflict was accepted');
check((int)scalar($pdo,"SELECT COUNT(*) FROM w2cpay_deliveries WHERE delivery_id='{$bindingConflict->deliveryId}'")===0,
    'PDO order binding conflict did not roll back delivery');
check((string)scalar($pdo,"SELECT order_id FROM w2cpay_invoice_snapshots WHERE invoice_no='{$invoiceNo}'")==='ORDER-PDO',
    'PDO order binding conflict changed snapshot binding');

// A second fresh fixture proves worker-side payload order revalidation.
$workerPdo=new PDO('sqlite::memory:'); $workerStore=new PdoReceiverStore($workerPdo); $workerStore->migrate();
$workerReceiver=new Receiver($workerStore); $workerInvoice='inv_01ARZ3NDEKTSV4RRFFQ69G5FAW';
$workerPaid=fixtureWebhook(201,201,1,'payment.paid',$workerInvoice,'ORDER-WORKER','PAID','EXACT');
$workerReceiver->consume($workerPaid,fn()=>null);
check($workerPdo->exec("UPDATE w2cpay_invoice_snapshots SET payload=json_set(payload,'$.data.order_id','ORDER-TAMPERED')")===1,
    'fixture payload tamper failed');
check($workerStore->claimNextFulfillment()===null,'PDO worker ignored payload order binding mismatch');

// ACK collision is an error; it must never be hidden by INSERT OR IGNORE.
throwsAny(fn()=>$workerStore->enqueueAcknowledgement($workerPaid,'ON_HOLD','REJECTED'),
    'PDO ACK payload collision was silently ignored');

// Even an externally recovered BLOCKED row may not re-arm after a worker has
// ever claimed it; ever_claimed is the irreversible fence.
$claimedPdo=new PDO('sqlite::memory:'); $claimedStore=new PdoReceiverStore($claimedPdo); $claimedStore->migrate();
$claimedReceiver=new Receiver($claimedStore); $claimedInvoice='inv_01ARZ3NDEKTSV4RRFFQ69G5FAX';
$claimedPaid=fixtureWebhook(221,221,1,'payment.paid',$claimedInvoice,'ORDER-CLAIMED','PAID','EXACT');
$claimedReceiver->consume($claimedPaid,fn()=>null);
check(is_array($claimedStore->claimNextFulfillment()),'fixture command was not claimed');
check($claimedPdo->exec("UPDATE w2cpay_fulfillments SET state='BLOCKED' WHERE invoice_no='{$claimedInvoice}'")===1,
    'fixture claimed BLOCKED transition failed');
$claimedReceiver->consume(fixtureWebhook(222,222,2,'payment.detected',$claimedInvoice,'ORDER-CLAIMED','DETECTED','PARTIAL'),fn()=>null);
$claimedReopen=fixtureWebhook(223,223,3,'payment.paid',$claimedInvoice,'ORDER-CLAIMED','PAID','EXACT');
check(!$claimedReceiver->consume($claimedReopen,fn()=>null)->fulfillmentClaimed &&
      (string)scalar($claimedPdo,"SELECT state||':'||ever_claimed FROM w2cpay_fulfillments WHERE invoice_no='{$claimedInvoice}'")==='BLOCKED:1',
    'PDO ever-claimed BLOCKED command was reopened');

// ACK worker ownership is a bounded, unpredictable lease. A crashed worker's
// expired RUNNING job is recoverable, while an active or stale token is fenced.
throwsAny(fn()=>new PdoReceiverStore(new PDO('sqlite::memory:'),0),
    'PDO ACK lease accepted a zero duration');
throwsAny(fn()=>new PdoReceiverStore(new PDO('sqlite::memory:'),PdoReceiverStore::MAX_ACK_LEASE_SECONDS+1),
    'PDO ACK lease accepted an unbounded duration');
$ackPdo=new PDO('sqlite::memory:'); $ackStore=new PdoReceiverStore($ackPdo); $ackStore->migrate();
$ackWebhook=fixtureWebhook(401,401,1,'payment.paid','inv_01ARZ3NDEKTSV4RRFFQ69G5FAZ','ORDER-ACK','PAID','EXACT');
$ackStore->enqueueAcknowledgement($ackWebhook,'PROCESSING','ACCEPTED');
$firstAckLease=$ackStore->claimNextAcknowledgement();
check(is_array($firstAckLease)&&preg_match('/^[0-9a-f]{64}$/D',(string)$firstAckLease['lease_token'])===1 &&
      (int)scalar($ackPdo,"SELECT attempt_count FROM w2cpay_ack_outbox WHERE delivery_id='{$ackWebhook->deliveryId}'")===1,
    'PDO ACK claim did not create a 256-bit lease or increment its attempt');
$ackStore->migrate();
check($ackStore->claimNextAcknowledgement()===null,
    'PDO ACK migrate or claimant stole an unexpired RUNNING lease');
throwsAny(fn()=>$ackStore->completeAcknowledgement($ackWebhook->deliveryId,str_repeat('0',64)),
    'PDO ACK completion accepted a foreign lease token');
throwsAny(fn()=>$ackStore->retryAcknowledgement($ackWebhook->deliveryId,str_repeat('0',64)),
    'PDO ACK retry accepted a foreign lease token');
check((string)scalar($ackPdo,"SELECT state FROM w2cpay_ack_outbox WHERE delivery_id='{$ackWebhook->deliveryId}'")==='RUNNING',
    'PDO foreign ACK token changed the current lease');
$expireAck=$ackPdo->prepare("UPDATE w2cpay_ack_outbox SET lease_expires_at=datetime(CURRENT_TIMESTAMP,'-1 second') WHERE delivery_id=?");
check($expireAck instanceof PDOStatement && $expireAck->execute([$ackWebhook->deliveryId]) && $expireAck->rowCount()===1,
    'PDO ACK crash fixture could not expire its lease');
throwsAny(fn()=>$ackStore->completeAcknowledgement($ackWebhook->deliveryId,$firstAckLease['lease_token']),
    'PDO expired ACK lease was allowed to complete');
$recoveredAckLease=$ackStore->claimNextAcknowledgement();
check(is_array($recoveredAckLease)&&$recoveredAckLease['delivery_id']===$ackWebhook->deliveryId &&
      $recoveredAckLease['lease_token']!==$firstAckLease['lease_token'] &&
      (int)scalar($ackPdo,"SELECT attempt_count FROM w2cpay_ack_outbox WHERE delivery_id='{$ackWebhook->deliveryId}'")===2,
    'PDO crashed ACK job was not recovered under a fresh lease');
throwsAny(fn()=>$ackStore->retryAcknowledgement($ackWebhook->deliveryId,$firstAckLease['lease_token']),
    'PDO stale ACK lease token mutated the replacement lease');
$ackStore->completeAcknowledgement($ackWebhook->deliveryId,$recoveredAckLease['lease_token']);
check((string)scalar($ackPdo,"SELECT state||':'||COALESCE(lease_token,'')||':'||COALESCE(lease_expires_at,'') FROM w2cpay_ack_outbox WHERE delivery_id='{$ackWebhook->deliveryId}'")==='COMPLETED::',
    'PDO ACK completion did not clear lease ownership');
check($ackStore->claimNextAcknowledgement()===null,
    'PDO terminal ACK row was re-armed');
throwsAny(fn()=>$ackStore->completeAcknowledgement($ackWebhook->deliveryId,$recoveredAckLease['lease_token']),
    'PDO terminal ACK completion did not enforce strict row count');

$retryWebhook=fixtureWebhook(402,402,1,'payment.paid','inv_01ARZ3NDEKTSV4RRFFQ69G5FB0','ORDER-ACK-RETRY','PAID','EXACT');
$ackStore->enqueueAcknowledgement($retryWebhook,'PROCESSING','ACCEPTED');
$retryLease=$ackStore->claimNextAcknowledgement();
check(is_array($retryLease),'PDO ACK retry fixture was not claimed');
$ackStore->retryAcknowledgement($retryWebhook->deliveryId,$retryLease['lease_token']);
check((string)scalar($ackPdo,"SELECT state||':'||COALESCE(lease_token,'') FROM w2cpay_ack_outbox WHERE delivery_id='{$retryWebhook->deliveryId}'")==='PENDING:',
    'PDO ACK retry did not clear lease ownership');
check($ackStore->claimNextAcknowledgement()===null,
    'PDO ACK retry ignored next_attempt_at');
$dueAck=$ackPdo->prepare("UPDATE w2cpay_ack_outbox SET next_attempt_at=datetime(CURRENT_TIMESTAMP,'-1 second') WHERE delivery_id=?");
check($dueAck instanceof PDOStatement && $dueAck->execute([$retryWebhook->deliveryId]) && $dueAck->rowCount()===1,
    'PDO ACK due fixture could not advance retry time');
$retriedLease=$ackStore->claimNextAcknowledgement();
check(is_array($retriedLease)&&$retriedLease['lease_token']!==$retryLease['lease_token'],
    'PDO due ACK retry did not receive a fresh lease token');
$ackStore->completeAcknowledgement($retryWebhook->deliveryId,$retriedLease['lease_token']);

// migrate() upgrades the previous no-lease schema and makes an orphaned legacy
// RUNNING row immediately reclaimable rather than permanently wedged.
$legacyAckPdo=new PDO('sqlite::memory:');
check($legacyAckPdo->exec("CREATE TABLE w2cpay_ack_outbox (
    delivery_id TEXT PRIMARY KEY,payload TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'PENDING',
    attempt_count INTEGER NOT NULL DEFAULT 0,next_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")===0,'legacy ACK schema fixture failed');
$legacyDelivery='whd_00000000000000000000000000000193';
$legacyInsert=$legacyAckPdo->prepare("INSERT INTO w2cpay_ack_outbox
    (delivery_id,payload,state,attempt_count) VALUES (?,?,'RUNNING',3)");
check($legacyInsert instanceof PDOStatement && $legacyInsert->execute([$legacyDelivery,'{}']),
    'legacy RUNNING ACK fixture failed');
$legacyAckStore=new PdoReceiverStore($legacyAckPdo); $legacyAckStore->migrate();
$legacyLease=$legacyAckStore->claimNextAcknowledgement();
check(is_array($legacyLease)&&$legacyLease['delivery_id']===$legacyDelivery&&
      preg_match('/^[0-9a-f]{64}$/D',(string)$legacyLease['lease_token'])===1&&
      (int)scalar($legacyAckPdo,"SELECT attempt_count FROM w2cpay_ack_outbox WHERE delivery_id='{$legacyDelivery}'")===4,
    'legacy RUNNING ACK row was not migrated and reclaimed');
$legacyAckStore->completeAcknowledgement($legacyDelivery,$legacyLease['lease_token']);

final class CaptureTransport implements HttpTransport {
    public array $request=[];
    public function post(string $url,array $headers,string $body): array { $this->request=compact('url','headers','body'); return ['status'=>201,'body'=>'{"success":true,"data":{}}']; }
}
$transport = new CaptureTransport();
(new ApiClient('https://pay.example.test','w2c_pk_live_test',$apiSecret,$transport))->acknowledge($verified,'PROCESSING','ACCEPTED');
$request = $transport->request; $requestBody = $request['body']; $h = $request['headers'];
$signing = "POST\n/api/v1/fulfillment-acks\n{$h['X-Timestamp']}\n{$h['X-Nonce']}\n" . hash('sha256',$requestBody);
check(hash_equals('v1='.hash_hmac('sha256',$signing,$apiSecret),$h['X-Signature']), 'ACK API signature invalid');
check(strlen(base64_decode(strtr($h['X-Nonce'],'-_','+/').'=',true) ?: '') === 32, 'nonce is not 32 bytes');
check($h['Idempotency-Key'] === 'ack_' . hash('sha256', $deliveryPaid), 'ACK idempotency is not delivery-stable');
$vector = json_decode(file_get_contents(dirname(__DIR__, 3) . '/docs/examples/golden/api-signatures.json'), true, 16, JSON_THROW_ON_ERROR);
$vectorSigning = $vector['method'] . "\n" . $vector['raw_request_target'] . "\n" . $vector['timestamp'] . "\n" . $vector['nonce'] . "\n" . hash('sha256', $vector['raw_body_utf8']);
check(hash_equals($vector['signature'], 'v1=' . hash_hmac('sha256', $vectorSigning, $vector['secret_utf8'])), 'shared API golden signature mismatch');
$webhookVector = json_decode(file_get_contents(dirname(__DIR__, 3) . '/docs/examples/golden/webhook-signatures.json'), true, 16, JSON_THROW_ON_ERROR);
$webhookVectorSecret = base64_decode(strtr($webhookVector['secret_base64url'], '-_', '+/') . '=', true);
check(is_string($webhookVectorSecret) && strlen($webhookVectorSecret) === 32 && rtrim(strtr(base64_encode($webhookVectorSecret), '+/', '-_'), '=') === $webhookVector['secret_base64url'], 'shared webhook secret encoding mismatch');
check($webhookVector['signed_payload_utf8'] === $webhookVector['timestamp'] . '.' . $webhookVector['raw_body_utf8'], 'shared webhook signed payload is not the exact timestamp/body join');
check(hash_equals($webhookVector['signature'], 'v1=' . hash_hmac('sha256', $webhookVector['signed_payload_utf8'], $webhookVectorSecret)), 'shared webhook golden signature mismatch');
$goldenVerified = $verifier->verify($webhookVector['headers'], $webhookVector['raw_body_utf8'], fn(int $version): ?string => $version === 3 ? $webhookVector['secret_base64url'] : null, (int)$webhookVector['timestamp']);
check($goldenVerified->eventId === $webhookVector['event_id'], 'shared webhook wire vector rejected');
$goldenPdo = new PDO('sqlite::memory:');
$goldenStore = new PdoReceiverStore($goldenPdo);
$goldenStore->migrate();
$goldenResult = (new Receiver($goldenStore))->consume($goldenVerified, fn() => null);
check($goldenResult->fulfillmentClaimed, 'shared payment.paid golden is not consumable by Receiver');
$createTransport = new CaptureTransport();
(new ApiClient('https://pay.example.test','w2c_pk_live_test',$apiSecret,$createTransport))->createPaymentIntent(['order_id'=>'ORDER-1001','pricing'=>['currency'=>'BTC','amount'=>'0.00125'],'payment_method'=>['network'=>'TRON','asset'=>'USDT']], 'order-1001-payment-create');
$create = $createTransport->request; $createHeaders = $create['headers'];
check(is_string(json_decode($create['body'], true, 16, JSON_THROW_ON_ERROR)['pricing']['amount']), 'create amount was not a string');
$createSigning = "POST\n/api/v1/payment-intents\n{$createHeaders['X-Timestamp']}\n{$createHeaders['X-Nonce']}\n" . hash('sha256', $create['body']);
check(hash_equals($createHeaders['X-Signature'], 'v1=' . hash_hmac('sha256', $createSigning, $apiSecret)), 'create API signature invalid');
echo "OK: HMAC, headers, body fence, paid containment, fulfillment terminal fencing, ACK lease recovery and API signature\n";
