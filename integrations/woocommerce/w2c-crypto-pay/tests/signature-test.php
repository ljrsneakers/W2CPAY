<?php
define('W2CPAY_STANDALONE_TEST', true);
require dirname(__DIR__) . '/includes/class-w2cpay-signature.php';
function w2cpay_test_require(bool $condition,string $message): void {
    if (!$condition) { fwrite(STDERR,"FAIL: {$message}\n"); exit(1); }
}
$api_secret='0123456789abcdef0123456789abcdef';
$webhook_secret=rtrim(strtr(base64_encode($api_secret),'+/','-_'),'=');
$body='{"id":"evt_00000000000000000000000000000001","type":"payment.paid","data":{"invoice_no":"inv_01ARZ3NDEKTSV4RRFFQ69G5FAV"}}';
$timestamp='1785232800';
$signature='v1='.hash_hmac('sha256',$timestamp.'.'.$body,$api_secret);
w2cpay_test_require(W2CPay_Signature::valid_webhook_secret($webhook_secret),'canonical webhook secret');
w2cpay_test_require(W2CPay_Signature::webhook($webhook_secret,$timestamp,$body,$signature),'valid webhook signature');
w2cpay_test_require(!W2CPay_Signature::webhook($webhook_secret,$timestamp,$body.'x',$signature),'tampered webhook body');
w2cpay_test_require(!W2CPay_Signature::webhook('short',$timestamp,$body,$signature),'short webhook secret');
foreach ([$api_secret,substr($webhook_secret,0,42),$webhook_secret.'=',$webhook_secret.'A','!'.substr($webhook_secret,1),substr($webhook_secret,0,-1).'Z'] as $invalid_webhook_secret) {
    w2cpay_test_require(!W2CPay_Signature::valid_webhook_secret($invalid_webhook_secret),'invalid webhook secret accepted');
    w2cpay_test_require(!W2CPay_Signature::webhook($invalid_webhook_secret,$timestamp,$body,$signature),'invalid webhook secret verified');
}
$api=W2CPay_Signature::api($api_secret,'POST','/api/v1/payment-intents','1785232800','nonce',$body);
w2cpay_test_require(hash_equals($api,hash_hmac('sha256',"POST\n/api/v1/payment-intents\n1785232800\nnonce\n".hash('sha256',$body),$api_secret)),'API signature preimage');
$nonce=rtrim(strtr(base64_encode(str_repeat("\x01",32)),'+/','-_'),'=');
w2cpay_test_require(strlen($nonce)===43 && preg_match('/^[A-Za-z0-9_-]{43}$/D',$nonce)===1,'canonical nonce');
$wire='v1='.W2CPay_Signature::api($api_secret,'POST','/api/v1/payment-intents',$timestamp,$nonce,$body);
w2cpay_test_require(preg_match('/^v1=[0-9a-f]{64}$/D',$wire)===1,'wire signature shape');
w2cpay_test_require($wire==='v1=627652bfb64ef8054139cedb4befa252d03e3702765eb60a5eb0bf6463739bed','API signature golden');

if (!defined('ABSPATH')) define('ABSPATH', __DIR__ . '/fake-wordpress/');
require dirname(__DIR__) . '/includes/class-w2cpay-webhook-controller.php';
$invoiceVersionValidator=(new ReflectionClass(W2CPay_Webhook_Controller::class))->getMethod('valid_invoice_version');
$invoiceVersionValidator->setAccessible(true);
w2cpay_test_require($invoiceVersionValidator->invoke(null,9007199254740991)===true,'maximum invoice version');
w2cpay_test_require($invoiceVersionValidator->invoke(null,9007199254740992)===false,'oversized invoice version');
w2cpay_test_require($invoiceVersionValidator->invoke(null,'4')===false,'string invoice version');
w2cpay_test_require($invoiceVersionValidator->invoke(null,0)===false,'zero invoice version');
$wireInteger=(new ReflectionClass(W2CPay_Webhook_Controller::class))->getMethod('parse_canonical_wire_integer');
$wireInteger->setAccessible(true);
w2cpay_test_require($wireInteger->invoke(null,'1',1,9007199254740991)===1,'canonical integer');
foreach (['01','+1','1.0',' 1','9007199254740992'] as $invalidInteger) {
    w2cpay_test_require($wireInteger->invoke(null,$invalidInteger,1,9007199254740991)===null,'non-canonical integer '.$invalidInteger);
}
echo "WooCommerce signature tests: PASS\n";
