#!/bin/sh
set -eu

wp_args="--path=/var/www/html --skip-themes"
wp $wp_args plugin is-active woocommerce
wp $wp_args plugin is-active w2c-crypto-pay

wp $wp_args eval '
global $wpdb;
$order_id=(int)get_option("w2cpay_e2e_order_id",0);
$order=wc_get_order($order_id);
if (!$order || $order->get_status()!=="pending" || $order->get_payment_method()!=="w2c_crypto_pay") {
  fwrite(STDERR,"fixture order contract failed\n"); exit(10);
}
$settings=get_option("woocommerce_w2c_crypto_pay_settings",[]);
if (($settings["test_mode"]??"")!=="yes" || ($settings["api_base_url"]??"")!=="https://gateway.invalid"
    || !W2CPay_Signature::valid_webhook_secret((string)($settings["webhook_secret"]??""))) {
  fwrite(STDERR,"isolated gateway settings contract failed\n"); exit(11);
}
foreach (["webhook_inbox","webhook_events","invoice_projection","commands","ack_outbox"] as $suffix) {
  $table=$wpdb->prefix."w2cpay_".$suffix;
  if ($wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s",$table))!==$table) {
    fwrite(STDERR,"missing plugin table: ".$table."\n"); exit(12);
  }
}
if ($order->is_paid()) { fwrite(STDERR,"fixture must never be paid\n"); exit(13); }
echo "WooCommerce fixture verification: PASS order=".$order_id."\n";
'

wp $wp_args eval-file /fixture/scenarios.php
