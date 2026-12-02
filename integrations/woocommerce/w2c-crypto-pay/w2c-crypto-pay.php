<?php
/**
 * Plugin Name: W2C Crypto Pay for WooCommerce
 * Description: Non-custodial USDT checkout with signed, once-only webhook processing.
 * Version: 0.3.1
 * Requires PHP: 8.1
 * WC requires at least: 8.0
 * Text Domain: w2c-crypto-pay
 */
defined('ABSPATH') || exit;

define('W2CPAY_WC_VERSION', '0.3.1');
define('W2CPAY_WC_FILE', __FILE__);
define('W2CPAY_WC_DIR', plugin_dir_path(__FILE__));

require_once W2CPAY_WC_DIR . 'includes/class-w2cpay-signature.php';
require_once W2CPAY_WC_DIR . 'includes/class-w2cpay-api-client.php';
require_once W2CPAY_WC_DIR . 'includes/class-w2cpay-webhook-controller.php';

register_activation_hook(__FILE__, ['W2CPay_Webhook_Controller', 'install']);
add_action('plugins_loaded', ['W2CPay_Webhook_Controller', 'maybe_upgrade'], 5);

function w2cpay_wc_load_gateway(): void {
    if (!class_exists('WC_Payment_Gateway')) {
        if (is_admin()) add_action('admin_notices','w2cpay_wc_missing_woocommerce_notice');
        return;
    }
    require_once W2CPAY_WC_DIR . 'includes/class-wc-gateway-w2cpay.php';
    add_filter('woocommerce_payment_gateways','w2cpay_wc_register_gateway');
}
function w2cpay_wc_register_gateway(array $gateways): array {
    if (class_exists('WC_Gateway_W2CPay')) $gateways[]='WC_Gateway_W2CPay';
    return $gateways;
}
function w2cpay_wc_missing_woocommerce_notice(): void {
    if (!current_user_can('activate_plugins')) return;
    echo '<div class="notice notice-error"><p>'
        . esc_html__('W2C Crypto Pay requires WooCommerce to be installed and active.','w2c-crypto-pay')
        . '</p></div>';
}
add_action('plugins_loaded','w2cpay_wc_load_gateway',20);

add_action('rest_api_init', ['W2CPay_Webhook_Controller', 'register_route']);
add_action('w2cpay_process_command', ['W2CPay_Webhook_Controller', 'process_command'], 10, 1);
add_action('w2cpay_retry_fulfillment_ack', ['W2CPay_Webhook_Controller', 'retry_ack'], 10, 1);
add_action('w2cpay_queue_sweep', ['W2CPay_Webhook_Controller', 'queue_sweep']);
