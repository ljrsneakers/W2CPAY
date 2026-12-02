<?php
defined('ABSPATH') || exit;

final class W2CPay_API_Client {
    private string $base_url;
    public function __construct(private string $api_key, private string $api_secret, string $base_url) {
        $this->base_url = rtrim($base_url, '/');
        if (!str_starts_with($this->base_url, 'https://')) {
            throw new InvalidArgumentException('W2C Pay API Base URL must use HTTPS.');
        }
    }

    public function create_payment_intent(array $payload, string $idempotency_key): array {
        return $this->post('/api/v1/payment-intents', $payload, $idempotency_key);
    }
    public function acknowledge(array $payload, string $idempotency_key): array {
        return $this->post('/api/v1/fulfillment-acks', $payload, $idempotency_key);
    }

    private function post(string $path, array $payload, string $idempotency_key): array {
        $raw = wp_json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($raw)) {
            throw new RuntimeException('Unable to encode W2C Pay request.');
        }
        $timestamp = (string) time();
        $nonce = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $signature = 'v1=' . W2CPay_Signature::api($this->api_secret, 'POST', $path, $timestamp, $nonce, $raw);
        $response = wp_safe_remote_post($this->base_url . $path, [
            'timeout' => 15,
            'redirection' => 0,
            'reject_unsafe_urls' => true,
            'headers' => [
                'Content-Type' => 'application/json', 'X-API-Key' => $this->api_key,
                'X-Timestamp' => $timestamp, 'X-Nonce' => $nonce,
                'X-Signature' => $signature, 'Idempotency-Key' => $idempotency_key,
            ],
            'body' => $raw,
        ]);
        if (is_wp_error($response)) {
            throw new RuntimeException('W2C Pay request failed: ' . $response->get_error_message());
        }
        $code = (int) wp_remote_retrieve_response_code($response);
        $body = json_decode((string) wp_remote_retrieve_body($response), true, 32, JSON_THROW_ON_ERROR);
        if ($code < 200 || $code >= 300 || empty($body['success']) || !is_array($body['data'] ?? null)) {
            throw new RuntimeException('W2C Pay rejected the request (HTTP ' . $code . ').');
        }
        return $body['data'];
    }
}
