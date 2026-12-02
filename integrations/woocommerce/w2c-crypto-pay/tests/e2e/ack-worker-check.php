<?php

global $wpdb;
$table = $wpdb->prefix . 'w2cpay_ack_outbox';
$delivery = 'whd_00000000000000000000000000000001';
$wpdb->query($wpdb->prepare(
    "UPDATE $table SET next_attempt_at=%s, locked_until=NULL, lease_token=NULL WHERE delivery_id=%s",
    gmdate('Y-m-d H:i:s', time() - 1),
    $delivery
));

W2CPay_Webhook_Controller::retry_ack($delivery);
$row = $wpdb->get_row($wpdb->prepare(
    "SELECT attempts,sent_at,lease_token,locked_until,last_error,next_attempt_at FROM $table WHERE delivery_id=%s",
    $delivery
), ARRAY_A);

if (!is_array($row)
    || (int) $row['attempts'] !== 1
    || $row['sent_at'] !== null
    || $row['lease_token'] !== null
    || $row['locked_until'] !== null
    || !is_string($row['last_error'])
    || $row['last_error'] === ''
    || strtotime($row['next_attempt_at'] . ' UTC') <= time()) {
    throw new RuntimeException('ACK retry did not release its fenced lease with durable backoff');
}

echo 'ACK_RETRY_PASS';
