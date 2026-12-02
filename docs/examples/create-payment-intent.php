<?php
require dirname(__DIR__, 2) . '/sdk/php/vendor/autoload.php';
$client = new W2CPay\ApiClient((string)getenv('W2CPAY_URL'), (string)getenv('W2CPAY_API_KEY'), (string)getenv('W2CPAY_API_SECRET'), new W2CPay\CurlTransport());
$result = $client->createPaymentIntent(['order_id'=>'ORDER-1001','pricing'=>['currency'=>'BTC','amount'=>'0.00125'],'payment_method'=>['network'=>'TRON','asset'=>'USDT']], 'order-1001-payment-create');
echo json_encode($result, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), PHP_EOL;
