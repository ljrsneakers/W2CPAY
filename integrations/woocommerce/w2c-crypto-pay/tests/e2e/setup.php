<?php

$settings = get_option('woocommerce_w2c_crypto_pay_settings', []);
$settings['webhook_secret'] = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY';
$settings['webhook_secret_version'] = '1';
update_option('woocommerce_w2c_crypto_pay_settings', $settings);

$order = wc_create_order();
$order->set_status('pending');
$order->set_payment_method('w2c_crypto_pay');
$order->save();
$order->update_meta_data('_w2cpay_invoice_no', 'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV');
$order->update_meta_data('_w2cpay_external_order_id', 'wc_' . get_current_blog_id() . '_' . $order->get_id());
if ((int)$order->save()!==(int)$order->get_id()) { throw new RuntimeException('fixture order binding save failed'); }
echo (string) $order->get_id();
