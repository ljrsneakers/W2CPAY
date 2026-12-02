<?php
declare(strict_types=1);

use W2CPay\Example\PdoReceiverStore;
use W2CPay\Receiver;
use W2CPay\WebhookException;
use W2CPay\WebhookVerifier;

require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/PdoReceiverStore.php';

header('Content-Type: application/json');
$raw = file_get_contents('php://input');
if (!is_string($raw)) {
    http_response_code(400);
    exit('{"accepted":false}');
}

try {
    // Production ingress MUST reject duplicate headers before PHP-FPM because common SAPIs collapse them.
    $verified = (new WebhookVerifier())->verify(getallheaders(), $raw, static function (int $version): ?string {
        $configuredVersion = (int)(getenv('W2CPAY_WEBHOOK_SECRET_VERSION') ?: 0);
        // Keep the exact canonical 43-character unpadded base64url value
        // disclosed by the W2C Pay admin API; WebhookVerifier decodes it.
        return $version === $configuredVersion ? (getenv('W2CPAY_WEBHOOK_SECRET') ?: null) : null;
    });
    $pdo = new PDO(getenv('MERCHANT_DSN') ?: 'sqlite:' . __DIR__ . '/merchant.sqlite', null, null,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $store = new PdoReceiverStore($pdo);
    $store->migrate();
    $result = (new Receiver($store))->consume($verified, static function (string $invoiceNo, string $orderId, array $payload) use ($pdo): void {
        // Only stage reversible local state in this transaction. claimPaidFulfillment()
        // already persisted a PENDING command; a separate merchant worker performs
        // warehouse/email/service side effects with its own idempotency guard.
        // Never call this code from return_url, success_url, or browser JavaScript.
        $statement = $pdo->prepare('UPDATE merchant_orders SET payment_status = ?, payment_reference = ?
            WHERE order_no = ? AND payment_status = ?');
        $statement->execute(['PROCESSING', $invoiceNo, $orderId, 'AWAITING_PAYMENT']);
        if ($statement->rowCount() !== 1) {
            throw new RuntimeException('merchant order missing or not fulfillable');
        }
    });

    // ACK is already in the local outbox committed above. A separate worker
    // sends/retries it; do not return 503 merely because W2C is unreachable now.
    http_response_code(202);
    echo json_encode(['accepted' => true, 'duplicate' => $result->duplicate], JSON_THROW_ON_ERROR);
} catch (WebhookException $e) {
    http_response_code(400);
    echo '{"accepted":false}';
} catch (Throwable $e) {
    // Non-2xx asks W2C to retry. Do not ACK if the local transaction did not commit.
    http_response_code(503);
    echo '{"accepted":false}';
}
