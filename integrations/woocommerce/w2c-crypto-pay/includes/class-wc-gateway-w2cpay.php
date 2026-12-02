<?php
defined('ABSPATH') || exit;

final class WC_Gateway_W2CPay extends WC_Payment_Gateway {
    public function __construct() {
        $this->id = 'w2c_crypto_pay';
        $this->method_title = 'W2C Crypto Pay';
        $this->method_description = 'USDT TRC20 through a privately deployed W2C Crypto Pay gateway.';
        $this->has_fields = false;
        $this->supports = ['products'];
        $this->init_form_fields();
        $this->init_settings();
        $this->title = $this->get_option('title', 'USDT (TRC20)');
        $this->description = $this->get_option('description', 'Pay the exact USDT amount on TRON.');
        add_action('woocommerce_update_options_payment_gateways_' . $this->id, [$this, 'process_admin_options']);
    }

    public function init_form_fields(): void {
        $this->form_fields = [
            'enabled' => ['title'=>'Enable','type'=>'checkbox','default'=>'no'],
            'title' => ['title'=>'Title','type'=>'text','default'=>'USDT (TRC20)'],
            'description' => ['title'=>'Description','type'=>'textarea'],
            'api_base_url' => ['title'=>'API Base URL','type'=>'url','description'=>'HTTPS only.'],
            'api_key' => ['title'=>'API Key','type'=>'text'],
            'api_secret' => ['title'=>'API Secret','type'=>'password'],
            'webhook_secret' => ['title'=>'Webhook Secret','type'=>'password','description'=>'The exact canonical 43-character unpadded base64url value disclosed once by W2C Pay.'],
            'webhook_secret_version' => ['title'=>'Webhook Secret Version','type'=>'number','default'=>'1','description'=>'Must exactly match X-W2CPay-Secret-Version.'],
            'previous_webhook_secret' => ['title'=>'Previous Webhook Secret (grace)','type'=>'password','description'=>'Optional prior canonical 43-character unpadded base64url value.'],
            'previous_webhook_secret_version' => ['title'=>'Previous Secret Version','type'=>'number','default'=>'0'],
            'webhook_endpoint_id' => ['title'=>'Webhook Endpoint ID','type'=>'text'],
            'network' => ['title'=>'Network','type'=>'select','options'=>['TRON'=>'TRON (TRC20)'],'default'=>'TRON'],
            'asset' => ['title'=>'Asset','type'=>'select','options'=>['USDT'=>'USDT'],'default'=>'USDT'],
            'expires_in' => ['title'=>'Invoice lifetime (seconds)','type'=>'number','default'=>'900'],
            'test_mode' => ['title'=>'Test mode','type'=>'checkbox','default'=>'no','description'=>'Use only with a separately isolated test deployment and test API credentials.'],
            'debug' => ['title'=>'Debug logging','type'=>'checkbox','default'=>'no'],
        ];
    }

    public function is_available(): bool {
        return parent::is_available() && str_starts_with((string)$this->get_option('api_base_url'), 'https://')
            && W2CPay_Signature::valid_webhook_secret((string)$this->get_option('webhook_secret'));
    }

    public function process_payment($order_id): array {
        $order = wc_get_order($order_id);
        if (!$order) { throw new RuntimeException('WooCommerce order not found.'); }
        $network = strtoupper(trim((string)$this->get_option('network', 'TRON')));
        $asset = strtoupper(trim((string)$this->get_option('asset', 'USDT')));
        if ($network !== 'TRON' || $asset !== 'USDT') {
            throw new RuntimeException('W2C Pay supports only TRON USDT in this plugin version.');
        }
        $client = new W2CPay_API_Client((string)$this->get_option('api_key'), (string)$this->get_option('api_secret'), (string)$this->get_option('api_base_url'));
        $external = 'wc_' . get_current_blog_id() . '_' . $order->get_id();
        $data = $client->create_payment_intent([
            'order_id'=>$external,
            'pricing'=>[
                'currency'=>strtoupper($order->get_currency()),
                'amount'=>(string)wc_format_decimal($order->get_total(), wc_get_price_decimals()),
            ],
            'payment_method'=>['network'=>$network, 'asset'=>$asset],
            'description'=>'WooCommerce order ' . $order->get_order_number(),
            'webhook_endpoint_id'=>(string)$this->get_option('webhook_endpoint_id'),
            'expires_in'=>max(60, min(86400, (int)$this->get_option('expires_in', 900))),
            'metadata'=>['woocommerce_order_id'=>(string)$order->get_id(), 'site_url_hash'=>hash('sha256', home_url('/'))],
        ], 'wc-create-' . get_current_blog_id() . '-' . $order->get_id());
        foreach (['invoice_no','payment_id'] as $field) {
            if (empty($data[$field]) || !is_string($data[$field])) { throw new RuntimeException('Incomplete W2C Pay response.'); }
        }
        if (empty($data['checkout_url']) || !str_starts_with((string)$data['checkout_url'], 'https://')) { throw new RuntimeException('Unsafe checkout URL.'); }
        $boundExternal=(string)$order->get_meta('_w2cpay_external_order_id',true);
        $boundInvoice=(string)$order->get_meta('_w2cpay_invoice_no',true);
        if (($boundExternal!=='' && $boundExternal!==$external)
            || ($boundInvoice!=='' && $boundInvoice!==$data['invoice_no'])) {
            throw new RuntimeException('W2C Pay order binding conflict.');
        }
        // This value is generated locally before the Payment Intent request and
        // becomes the immutable webhook-to-order binding. The Receiver compares
        // data.order_id byte-for-byte; it never derives trust from invoice_no alone.
        $order->update_meta_data('_w2cpay_external_order_id',$external);
        $order->update_meta_data('_w2cpay_invoice_no', $data['invoice_no']);
        $order->update_meta_data('_w2cpay_payment_id', $data['payment_id']);
        $order->set_status('on-hold', 'Awaiting confirmed USDT payment.');
        if ((int)$order->save()!==(int)$order_id) {
            throw new RuntimeException('W2C Pay order binding persistence failed.');
        }
        return ['result'=>'success','redirect'=>esc_url_raw($data['checkout_url'])];
    }
}
