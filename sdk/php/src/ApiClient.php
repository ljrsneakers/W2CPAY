<?php
declare(strict_types=1);

namespace W2CPay;

interface HttpTransport
{
    /** @param array<string,string> $headers @return array{status:int,body:string} */
    public function post(string $url, array $headers, string $body): array;
}

final class CurlTransport implements HttpTransport
{
    public function __construct(private readonly int $connectTimeoutMs = 2000, private readonly int $timeoutMs = 10000) {}

    public function post(string $url, array $headers, string $body): array
    {
        if (!extension_loaded('curl')) {
            throw new \RuntimeException('ext-curl is required');
        }
        $handle = curl_init($url);
        $lines = [];
        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }
        curl_setopt_array($handle, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $lines,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_CONNECTTIMEOUT_MS => $this->connectTimeoutMs,
            CURLOPT_TIMEOUT_MS => $this->timeoutMs, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS]);
        $response = curl_exec($handle);
        if (!is_string($response)) {
            $message = curl_error($handle);
            curl_close($handle);
            throw new \RuntimeException('W2C API transport failed: ' . $message);
        }
        $status = (int)curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);
        return ['status' => $status, 'body' => $response];
    }
}

final class ApiClient
{
    public function __construct(
        private readonly string $baseUrl,
        private readonly string $apiKey,
        private readonly string $apiSecret,
        private readonly HttpTransport $transport,
    ) {
        if (!str_starts_with($baseUrl, 'https://') || strlen($apiSecret) < 32) {
            throw new \InvalidArgumentException('HTTPS base URL and a strong API secret are required');
        }
    }

    /**
     * @param array<string,mixed> $payload Monetary values must be decimal strings.
     * @return array<string,mixed>
     */
    public function createPaymentIntent(array $payload, string $idempotencyKey): array
    {
        $pricing = $payload['pricing'] ?? null;
        if (!is_array($pricing) || !is_string($pricing['amount'] ?? null) ||
            !preg_match('/^(0|[1-9][0-9]*)(\.[0-9]+)?$/D', $pricing['amount']) ||
            !is_string($pricing['currency'] ?? null) || !is_string($payload['order_id'] ?? null)) {
            throw new \InvalidArgumentException('order_id, pricing.currency and decimal-string pricing.amount are required');
        }
        if (!preg_match('/^[\x21-\x7e]{16,128}$/D', $idempotencyKey) || str_contains($idempotencyKey, ',')) {
            throw new \InvalidArgumentException('Idempotency-Key must be 16-128 visible ASCII characters');
        }
        $body = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
        return $this->postSigned('/api/v1/payment-intents', $body, $idempotencyKey, 'payment intent');
    }

    /** @return array<string,mixed> */
    public function acknowledge(VerifiedWebhook $webhook, string $merchantOrderStatus, string $processingResult): array
    {
        $data = $webhook->payload['data'] ?? null;
        $invoiceNo = is_array($data) ? ($data['invoice_no'] ?? null) : null;
        if (!is_string($invoiceNo) || $invoiceNo === '') {
            throw new \InvalidArgumentException('webhook has no invoice_no');
        }
        return $this->acknowledgePayload(['invoice_no' => $invoiceNo, 'delivery_id' => $webhook->deliveryId,
            'event_id' => $webhook->eventId, 'invoice_version' => $webhook->invoiceVersion,
            'merchant_order_status' => $merchantOrderStatus, 'processing_result' => $processingResult]);
    }

    /** @param array<string,mixed> $payload @return array<string,mixed> */
    public function acknowledgePayload(array $payload): array
    {
        $deliveryId = $payload['delivery_id'] ?? null;
        if (!is_string($deliveryId) || $deliveryId === '') throw new \InvalidArgumentException('delivery_id required');
        $body = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        return $this->postSigned('/api/v1/fulfillment-acks', $body, 'ack_' . hash('sha256', $deliveryId), 'ACK');
    }

    /** @return array<string,mixed> */
    private function postSigned(string $path, string $body, string $idempotency, string $operation): array
    {
        $timestamp = (string)time();
        $nonce = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $signing = "POST\n{$path}\n{$timestamp}\n{$nonce}\n" . hash('sha256', $body);
        $headers = ['Content-Type' => 'application/json', 'X-API-Key' => $this->apiKey, 'X-Timestamp' => $timestamp,
            'X-Nonce' => $nonce, 'X-Signature' => 'v1=' . hash_hmac('sha256', $signing, $this->apiSecret),
            'Idempotency-Key' => $idempotency];
        $response = $this->transport->post(rtrim($this->baseUrl, '/') . $path, $headers, $body);
        if ($response['status'] < 200 || $response['status'] > 299) {
            throw new \RuntimeException('W2C ' . $operation . ' failed with HTTP ' . $response['status']);
        }
        $decoded = json_decode($response['body'], true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || ($decoded['success'] ?? false) !== true) {
            throw new \RuntimeException('W2C ' . $operation . ' response is invalid');
        }
        return $decoded;
    }
}
