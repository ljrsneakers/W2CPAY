<?php
declare(strict_types=1);

use W2CPay\ApiClient;
use W2CPay\CurlTransport;
use W2CPay\Example\PdoReceiverStore;

require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/PdoReceiverStore.php';

$pdo = new PDO(getenv('MERCHANT_DSN') ?: 'sqlite:' . __DIR__ . '/merchant.sqlite', null, null,
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$store = new PdoReceiverStore($pdo);
$store->migrate();
$api = new ApiClient(getenv('W2CPAY_API_BASE_URL') ?: '', getenv('W2CPAY_API_KEY') ?: '',
    getenv('W2CPAY_API_SECRET') ?: '', new CurlTransport());

$job = $store->claimNextAcknowledgement();
if ($job === null) exit(0);
try {
    $payload = json_decode($job['payload'], true, 16, JSON_THROW_ON_ERROR);
    if (!is_array($payload)) throw new RuntimeException('invalid ACK outbox payload');
    $api->acknowledgePayload($payload);
} catch (Throwable $e) {
    try {
        $store->retryAcknowledgement($job['delivery_id'], $job['lease_token']);
        fwrite(STDERR, "ACK delivery failed and was rescheduled\n");
    } catch (Throwable $leaseError) {
        fwrite(STDERR, "ACK delivery failed after its worker lease was lost\n");
    }
    exit(1);
}

try {
    $store->completeAcknowledgement($job['delivery_id'], $job['lease_token']);
} catch (Throwable $e) {
    // The API request is idempotent by Delivery ID. A new owner may safely
    // retry it, but this stale worker must not mutate the replacement lease.
    fwrite(STDERR, "ACK response was accepted after its worker lease was lost\n");
    exit(1);
}
