#!/bin/sh
set -eu

wp_args="--path=/var/www/html --skip-plugins --skip-themes"

if ! wp $wp_args core is-installed >/dev/null 2>&1; then
  wp $wp_args core install \
    --url="$W2CPAY_WC_E2E_URL" \
    --title="W2C Pay WooCommerce E2E" \
    --admin_user="fixture-admin" \
    --admin_password="fixture-admin-password-only" \
    --admin_email="fixture@example.invalid" \
    --skip-email
fi

if ! wp $wp_args plugin is-installed woocommerce; then
  wp $wp_args plugin install woocommerce --version="$W2CPAY_WC_VERSION"
fi
wp $wp_args plugin activate woocommerce
wp $wp_args plugin activate w2c-crypto-pay

wp $wp_args option update woocommerce_currency USD
wp $wp_args option update woocommerce_w2c_crypto_pay_settings \
  '{"enabled":"yes","title":"USDT (TRC20) E2E","api_base_url":"https://gateway.invalid","api_key":"fixture-key","api_secret":"fixture-secret-never-used","webhook_secret":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY","webhook_secret_version":"1","webhook_endpoint_id":"whep_fixture","network":"TRON","asset":"USDT","expires_in":"900","test_mode":"yes","debug":"yes"}' \
  --format=json

wp --path=/var/www/html eval-file /fixture/seed.php
echo "WooCommerce E2E fixture initialized"
