<?php
define('ABSPATH', __DIR__ . '/fake-wordpress/');
$GLOBALS['w2cpay_test_actions']=[];
$GLOBALS['w2cpay_test_filters']=[];
$GLOBALS['w2cpay_test_activation']=null;
function w2cpay_load_test_require(bool $condition,string $message): void {
    if (!$condition) { fwrite(STDERR,"FAIL: {$message}\n"); exit(1); }
}
function plugin_dir_path(string $file): string { return dirname($file) . DIRECTORY_SEPARATOR; }
function register_activation_hook(string $file, $callback): void { $GLOBALS['w2cpay_test_activation']=$callback; }
function add_action(string $hook,$callback,int $priority=10,int $args=1): void { $GLOBALS['w2cpay_test_actions'][$hook][]=$callback; }
function add_filter(string $hook,$callback): void { $GLOBALS['w2cpay_test_filters'][$hook][]=$callback; }
function is_admin(): bool { return false; }
function current_user_can(string $cap): bool { return true; }
function esc_html__(string $text,string $domain): string { return $text; }

require dirname(__DIR__) . '/w2c-crypto-pay.php';
w2cpay_load_test_require(!class_exists('WC_Gateway_W2CPay',false),'gateway loaded before WooCommerce');
w2cpay_load_test_require($GLOBALS['w2cpay_test_activation']===['W2CPay_Webhook_Controller','install'],'activation callback');
w2cpay_load_test_require(isset($GLOBALS['w2cpay_test_actions']['plugins_loaded']),'plugins_loaded hooks');

eval('class WC_Payment_Gateway {}');
w2cpay_wc_load_gateway();
w2cpay_load_test_require(class_exists('WC_Gateway_W2CPay',false),'gateway not loaded after WooCommerce');
w2cpay_load_test_require(in_array('w2cpay_wc_register_gateway',$GLOBALS['w2cpay_test_filters']['woocommerce_payment_gateways'],true),'gateway filter missing');
echo "WooCommerce load-order test: PASS\n";
