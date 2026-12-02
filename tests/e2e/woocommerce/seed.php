<?php
defined('ABSPATH') || exit(1);

$existing = (int) get_option('w2cpay_e2e_order_id', 0);
if ($existing > 0 && wc_get_order($existing)) {
    echo "Fixture order already exists: {$existing}\n";
    return;
}

$product = new WC_Product_Simple();
$product->set_name('W2C Pay E2E Virtual Product');
$product->set_regular_price('19.99');
$product->set_virtual(true);
$product->set_status('publish');
$product_id = $product->save();

$order = wc_create_order(['status' => 'pending', 'created_via' => 'w2cpay-e2e-fixture']);
$order->add_product(wc_get_product($product_id), 1);
$order->set_currency('USD');
$order->set_payment_method('w2c_crypto_pay');
$order->set_payment_method_title('USDT (TRC20) E2E');
$order->calculate_totals();
$order->add_order_note('Fixture only: no real chain payment and no fulfillment.');
$order->save();
update_option('w2cpay_e2e_order_id', $order->get_id(), false);
echo "Created fixture order: {$order->get_id()}\n";

