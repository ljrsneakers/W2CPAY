<?php
defined('ABSPATH') || defined('W2CPAY_STANDALONE_TEST') || exit;

final class W2CPay_Signature {
    public static function api(string $secret, string $method, string $path, string $timestamp, string $nonce, string $raw_body): string {
        $body_hash = hash('sha256', $raw_body);
        return hash_hmac('sha256', strtoupper($method) . "\n" . $path . "\n" . $timestamp . "\n" . $nonce . "\n" . $body_hash, $secret);
    }

    public static function webhook(string $secret, string $timestamp, string $raw_body, string $provided): bool {
        $raw_secret = self::decode_webhook_secret($secret);
        if ($raw_secret === null || !preg_match('/^v1=([0-9a-f]{64})$/D', $provided, $match)) {
            return false;
        }
        $expected = hash_hmac('sha256', $timestamp . '.' . $raw_body, $raw_secret);
        if (function_exists('sodium_memzero')) sodium_memzero($raw_secret);
        return hash_equals($expected, $match[1]);
    }

    public static function valid_webhook_secret(string $secret): bool {
        $raw_secret = self::decode_webhook_secret($secret);
        if ($raw_secret === null) return false;
        if (function_exists('sodium_memzero')) sodium_memzero($raw_secret);
        return true;
    }

    private static function decode_webhook_secret(string $secret): ?string {
        if (!preg_match('/^[A-Za-z0-9_-]{43}$/D', $secret)) return null;
        $raw_secret = base64_decode(strtr($secret, '-_', '+/') . '=', true);
        if (!is_string($raw_secret) || strlen($raw_secret) !== 32
            || rtrim(strtr(base64_encode($raw_secret), '+/', '-_'), '=') !== $secret) return null;
        return $raw_secret;
    }
}
