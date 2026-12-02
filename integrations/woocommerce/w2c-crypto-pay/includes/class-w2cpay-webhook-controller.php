<?php
defined('ABSPATH') || exit;

final class W2CPay_Webhook_Controller {
    private const NS = 'w2cpay/v1';
    private const ROUTE = '/webhook';
    private const WIRE_VERSION = '2026-07-28';
    private const SCHEMA_VERSION = '4';
    private const MAX_SAFE_INTEGER = 9007199254740991;
    private const SUPPORTED_EVENTS = [
        'payment.created', 'payment.detected', 'payment.partial',
        'payment.confirming', 'payment.paid', 'payment.overpaid',
        'payment.expired', 'payment.cancelled', 'payment.manual_review',
        'payment.refunded',
    ];
    private const HOLD_EVENTS = [
        'payment.manual_review', 'payment.overpaid', 'payment.refunded',
        'payment.cancelled',
    ];
    private const EVENT_STATUSES = [
        'payment.created'=>'PENDING', 'payment.detected'=>'DETECTED',
        'payment.partial'=>'PARTIAL', 'payment.confirming'=>'CONFIRMING',
        'payment.paid'=>'PAID', 'payment.overpaid'=>'OVERPAID',
        'payment.expired'=>'EXPIRED', 'payment.cancelled'=>'CANCELLED',
        'payment.manual_review'=>'MANUAL_REVIEW', 'payment.refunded'=>'REFUNDED',
    ];

    private static function table(string $name): string { global $wpdb; return $wpdb->prefix . 'w2cpay_' . $name; }

    public static function maybe_upgrade(): void {
        if ((string)get_option('w2cpay_wc_schema_version', '') !== self::SCHEMA_VERSION) self::install();
    }

    public static function install(): void {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $charset = $wpdb->get_charset_collate();
        $inbox = self::table('webhook_inbox');
        $events = self::table('webhook_events');
        $projection = self::table('invoice_projection');
        $commands = self::table('commands');
        $acks = self::table('ack_outbox');

        dbDelta("CREATE TABLE $inbox (
          delivery_id varchar(64) NOT NULL, event_id varchar(64) NOT NULL,
          invoice_no varchar(70) NOT NULL, invoice_version bigint unsigned NOT NULL,
          event_type varchar(64) NOT NULL, payload_sha256 char(64) NOT NULL,
          processing_result varchar(16) NOT NULL, reason varchar(64) NOT NULL,
          order_id bigint unsigned NOT NULL, external_order_id varchar(128) NOT NULL DEFAULT '',
          received_at datetime(6) NOT NULL,
          PRIMARY KEY  (delivery_id),
          KEY ix_event (event_id),
          KEY ix_invoice (invoice_no,invoice_version)
        ) ENGINE=InnoDB $charset;");
        dbDelta("CREATE TABLE $events (
          event_id varchar(64) NOT NULL, invoice_no varchar(70) NOT NULL,
          invoice_version bigint unsigned NOT NULL, event_type varchar(64) NOT NULL,
          payload_sha256 char(64) NOT NULL, order_id bigint unsigned NOT NULL,
          external_order_id varchar(128) NOT NULL DEFAULT '', first_delivery_id varchar(64) NOT NULL,
          first_seen_at datetime(6) NOT NULL,
          PRIMARY KEY  (event_id)
        ) ENGINE=InnoDB $charset;");
        dbDelta("CREATE TABLE $projection (
          invoice_no varchar(70) NOT NULL, order_id bigint unsigned NOT NULL,
          external_order_id varchar(128) NOT NULL DEFAULT '',
          invoice_version bigint unsigned NOT NULL DEFAULT 0, event_id varchar(64) NOT NULL DEFAULT '',
          event_type varchar(64) NOT NULL DEFAULT '', payment_status varchar(24) NOT NULL DEFAULT '',
          funding_outcome varchar(24) NOT NULL DEFAULT '', paid_applied tinyint(1) NOT NULL DEFAULT 0,
          updated_at datetime(6) NOT NULL,
          PRIMARY KEY  (invoice_no)
        ) ENGINE=InnoDB $charset;");
        dbDelta("CREATE TABLE $commands (
          event_id varchar(64) NOT NULL, invoice_no varchar(70) NOT NULL, order_id bigint unsigned NOT NULL,
          external_order_id varchar(128) NOT NULL DEFAULT '', invoice_version bigint unsigned NOT NULL,
          action varchar(16) NOT NULL, payment_status varchar(24) NOT NULL, funding_outcome varchar(24) NOT NULL,
          state varchar(16) NOT NULL, ever_claimed tinyint(1) NOT NULL DEFAULT 0,
          delivery_id varchar(64) NOT NULL, claimed_at datetime(6) NULL,
          created_at datetime(6) NOT NULL,
          PRIMARY KEY  (event_id),
          KEY ix_ready (state,created_at)
        ) ENGINE=InnoDB $charset;");
        dbDelta("CREATE TABLE $acks (
          delivery_id varchar(64) NOT NULL, payload longtext NOT NULL, attempts int unsigned NOT NULL DEFAULT 0,
          next_attempt_at datetime(6) NOT NULL, sent_at datetime(6) NULL, last_error varchar(255) NULL,
          lease_token varchar(64) NULL, locked_until datetime(6) NULL,
          PRIMARY KEY  (delivery_id),
          KEY ix_ack (next_attempt_at,sent_at,locked_until)
        ) ENGINE=InnoDB $charset;");

        // Older releases incorrectly made event_id unique in the Delivery Inbox.
        // Event identity now belongs to webhook_events, while each retry Delivery
        // remains independently durable in webhook_inbox.
        $legacyIndexes = self::db_get_rows("SHOW INDEX FROM `$inbox` WHERE Key_name='uq_event'");
        if (count($legacyIndexes) > 0) self::db_exec("ALTER TABLE `$inbox` DROP INDEX `uq_event`");

        // Preserve legacy event identities before allowing a second Delivery.
        // external_order_id was not stored by the old schema, so the empty value
        // remains a fail-closed legacy marker until a newer authenticated event
        // binds the projection to the immutable WooCommerce order metadata.
        self::db_exec("INSERT INTO `$events`
          (event_id,invoice_no,invoice_version,event_type,payload_sha256,order_id,external_order_id,first_delivery_id,first_seen_at)
          SELECT i.event_id,i.invoice_no,i.invoice_version,i.event_type,i.payload_sha256,i.order_id,'',i.delivery_id,i.received_at
          FROM `$inbox` i LEFT JOIN `$events` e ON e.event_id=i.event_id
          WHERE e.event_id IS NULL");

        foreach ([$inbox,$events,$projection,$commands,$acks] as $requiredTable) {
            $found=$wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$requiredTable));
            if ($wpdb->last_error !== '' || $found !== $requiredTable) throw new RuntimeException('W2C Pay schema installation failed.');
        }
        foreach ([$inbox,$events,$projection,$commands] as $boundTable) {
            $columns=self::db_get_rows("SHOW COLUMNS FROM `$boundTable` LIKE 'external_order_id'");
            if (count($columns)!==1) throw new RuntimeException('W2C Pay order-binding column installation failed.');
        }
        if (count(self::db_get_rows("SHOW COLUMNS FROM `$commands` LIKE 'ever_claimed'"))!==1) {
            throw new RuntimeException('W2C Pay command claim fence installation failed.');
        }
        if (count(self::db_get_rows("SHOW INDEX FROM `$inbox` WHERE Key_name='uq_event'"))!==0
            || count(self::db_get_rows("SHOW INDEX FROM `$inbox` WHERE Key_name='ix_event'"))===0) {
            throw new RuntimeException('W2C Pay Delivery/Event index migration failed.');
        }
        if (!update_option('w2cpay_wc_schema_version', self::SCHEMA_VERSION, false)
            && (string)get_option('w2cpay_wc_schema_version', '') !== self::SCHEMA_VERSION) {
            throw new RuntimeException('W2C Pay schema version persistence failed.');
        }
        if (function_exists('as_schedule_recurring_action')) {
            as_schedule_recurring_action(time()+60,60,'w2cpay_queue_sweep',[],'w2cpay',true);
        } elseif (!wp_next_scheduled('w2cpay_queue_sweep')) {
            wp_schedule_event(time()+60,'hourly','w2cpay_queue_sweep');
        }
    }

    public static function register_route(): void {
        register_rest_route(self::NS, self::ROUTE, [
            'methods'=>'POST', 'callback'=>[self::class,'receive'], 'permission_callback'=>'__return_true',
        ]);
    }

    public static function receive(WP_REST_Request $request): WP_REST_Response {
        $raw = $request->get_body();
        if (!is_string($raw) || strlen($raw) < 2 || strlen($raw) > 131072) return self::error(400, 'INVALID_BODY');
        $requestHeaders=$request->get_headers();
        $verification = $requestHeaders['x_w2cpay_verification'] ?? [];
        if (is_array($verification) && count($verification) === 1 && $verification[0] === 'v1') {
            try { $proof=json_decode($raw,true,4,JSON_THROW_ON_ERROR); } catch(Throwable) { return self::error(400,'INVALID_VERIFICATION'); }
            if (!is_array($proof) || array_keys($proof)!==['attempt_id','challenge']
                || !is_string($proof['attempt_id']) || !preg_match('/^[0-9a-f-]{36}$/D',$proof['attempt_id'])
                || !is_string($proof['challenge']) || !preg_match('/^[A-Za-z0-9_-]{22,342}$/D',$proof['challenge'])) return self::error(400,'INVALID_VERIFICATION');
            return new WP_REST_Response(['attempt_id'=>$proof['attempt_id'],'challenge'=>$proof['challenge']],200);
        }
        $contentTypes=$requestHeaders['content_type']??$requestHeaders['content-type']??[];
        if (!is_array($contentTypes) || count($contentTypes)!==1
            || strtolower(trim(explode(';',$contentTypes[0],2)[0]))!=='application/json') return self::error(400,'INVALID_CONTENT_TYPE');

        $headers = [];
        foreach (['x_w2cpay_event','x_w2cpay_delivery','x_w2cpay_timestamp','x_w2cpay_signature','x_w2cpay_webhook_version','x_w2cpay_secret_version'] as $name) {
            $values = $requestHeaders[$name] ?? [];
            if (!is_array($values) || count($values) !== 1 || !is_string($values[0])
                || $values[0] === '' || trim($values[0]) !== $values[0]
                || str_contains($values[0], ',') || preg_match('/[\x00-\x1f\x7f]/', $values[0])) {
                return self::error(400, 'INVALID_HEADERS');
            }
            $headers[$name] = $values[0];
        }
        if ($headers['x_w2cpay_webhook_version'] !== self::WIRE_VERSION) return self::error(400, 'UNSUPPORTED_VERSION');
        if (!in_array($headers['x_w2cpay_event'],self::SUPPORTED_EVENTS,true)) return self::error(400,'UNSUPPORTED_EVENT');

        $timestamp=self::parse_canonical_wire_integer($headers['x_w2cpay_timestamp'],1,PHP_INT_MAX);
        if ($timestamp===null) return self::error(400,'INVALID_TIMESTAMP');
        if (abs(time()-$timestamp)>300) return self::error(401,'STALE_WEBHOOK');
        $wireSecretVersion=self::parse_canonical_wire_integer($headers['x_w2cpay_secret_version'],1,self::MAX_SAFE_INTEGER);
        if ($wireSecretVersion===null) return self::error(400,'INVALID_SECRET_VERSION');

        $settings=get_option('woocommerce_w2c_crypto_pay_settings',[]);
        if (!is_array($settings)) return self::error(503,'WEBHOOK_CONFIGURATION_ERROR');
        $currentVersion=self::parse_config_integer($settings['webhook_secret_version']??null,1,self::MAX_SAFE_INTEGER);
        $previousRaw=$settings['previous_webhook_secret_version']??'0';
        $previousVersion=self::parse_config_integer($previousRaw,0,self::MAX_SAFE_INTEGER);
        if ($currentVersion===null || $previousVersion===null) return self::error(503,'WEBHOOK_CONFIGURATION_ERROR');
        if ($wireSecretVersion===$currentVersion) $secret=$settings['webhook_secret']??null;
        elseif ($previousVersion>0 && $wireSecretVersion===$previousVersion) $secret=$settings['previous_webhook_secret']??null;
        else return self::error(401,'UNKNOWN_SECRET_VERSION');
        if (!is_string($secret) || !W2CPay_Signature::valid_webhook_secret($secret)) return self::error(503,'WEBHOOK_CONFIGURATION_ERROR');
        if (!W2CPay_Signature::webhook($secret,$headers['x_w2cpay_timestamp'],$raw,$headers['x_w2cpay_signature'])) return self::error(401,'INVALID_SIGNATURE');

        try { $envelope=json_decode($raw,true,32,JSON_THROW_ON_ERROR); } catch(Throwable) { return self::error(400,'INVALID_JSON'); }
        if (!is_array($envelope)) return self::error(400,'ENVELOPE_MISMATCH');
        $topKeys=array_keys($envelope); sort($topKeys,SORT_STRING);
        if ($topKeys!==['created_at','data','id','type'] || !is_string($envelope['id']??null)
            || ($envelope['type']??null)!==$headers['x_w2cpay_event'] || !is_string($envelope['created_at']??null)
            || !self::valid_utc_timestamp($envelope['created_at']) || !is_array($envelope['data']??null)) return self::error(400,'ENVELOPE_MISMATCH');

        $eventId=$envelope['id']; $eventType=$envelope['type']; $data=$envelope['data'];
        $deliveryId=$headers['x_w2cpay_delivery'];
        $invoiceNo=$data['invoice_no']??null; $externalOrderId=$data['order_id']??null;
        $version=$data['invoice_version']??null;
        if (!preg_match('/^evt_[0-9a-f]{32}$/D',$eventId) || !preg_match('/^whd_[0-9a-f]{32}$/D',$deliveryId)
            || !is_string($invoiceNo) || !preg_match('/^inv_[0-9A-HJKMNP-TV-Z]{26}$/D',$invoiceNo)
            || !self::valid_invoice_version($version) || !self::valid_external_order_id($externalOrderId)) return self::error(400,'INVALID_ENVELOPE');
        $paymentStatus=$data['status']??null; $fundingOutcome=$data['funding_outcome']??null;
        if (!is_string($paymentStatus) || strlen($paymentStatus)<1 || strlen($paymentStatus)>24
            || !is_string($fundingOutcome) || strlen($fundingOutcome)<1 || strlen($fundingOutcome)>24) return self::error(400,'INVALID_ENVELOPE');

        $orders=wc_get_orders(['limit'=>2,'return'=>'objects','meta_key'=>'_w2cpay_invoice_no','meta_value'=>$invoiceNo]);
        if (!is_array($orders) || count($orders)!==1) return self::error(404,'ORDER_NOT_FOUND');
        $order=$orders[0];
        if (!is_object($order) || !method_exists($order,'get_id')) return self::error(503,'TEMPORARY_FAILURE');
        if ((string)$order->get_meta('_w2cpay_invoice_no',true)!==$invoiceNo
            || (string)$order->get_meta('_w2cpay_external_order_id',true)!==$externalOrderId) return self::error(409,'ORDER_BINDING_CONFLICT');

        try {
            $outcome=self::ingest($deliveryId,$eventId,$invoiceNo,$version,$eventType,$paymentStatus,$fundingOutcome,
                hash('sha256',$raw),(int)$order->get_id(),$externalOrderId);
        } catch(DomainException $e) {
            $code=in_array($e->getMessage(),['DELIVERY_CONFLICT','EVENT_CONFLICT','INVOICE_MAPPING_CONFLICT'],true)
                ? $e->getMessage() : 'IDENTITY_CONFLICT';
            return self::error(409,$code);
        } catch(Throwable $e) {
            self::log('Webhook persistence failed',$e);
            return self::error(503,'TEMPORARY_FAILURE');
        }
        if ($outcome['schedule_command']) self::schedule('w2cpay_process_command',['event_id'=>$eventId],time()+1);
        if ($outcome['schedule_ack']) self::schedule('w2cpay_retry_fulfillment_ack',['delivery_id'=>$deliveryId],time()+2);
        return new WP_REST_Response(['accepted'=>true,'processing_result'=>$outcome['processing_result'],
            'delivery_disposition'=>$outcome['delivery_disposition']],200);
    }

    private static function valid_invoice_version(mixed $value): bool {
        return is_int($value) && $value>=1 && $value<=self::MAX_SAFE_INTEGER;
    }

    private static function parse_canonical_wire_integer(string $raw,int $minimum,int $maximum): ?int {
        if (!preg_match('/^(?:0|[1-9][0-9]*)$/D',$raw)) return null;
        $maxText=(string)$maximum;
        if (strlen($raw)>strlen($maxText) || (strlen($raw)===strlen($maxText) && strcmp($raw,$maxText)>0)) return null;
        $value=(int)$raw;
        return $value>=$minimum && $value<=$maximum && (string)$value===$raw ? $value : null;
    }

    private static function parse_config_integer(mixed $raw,int $minimum,int $maximum): ?int {
        if (is_int($raw)) return $raw>=$minimum && $raw<=$maximum ? $raw : null;
        return is_string($raw) ? self::parse_canonical_wire_integer($raw,$minimum,$maximum) : null;
    }

    private static function valid_utc_timestamp(string $value): bool {
        if (!preg_match('/^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,6})?Z$/D',$value)) return false;
        try { $time=new DateTimeImmutable($value); } catch(Throwable) { return false; }
        $utc=$time->setTimezone(new DateTimeZone('UTC'));
        $canonical=$utc->format('Y-m-d\TH:i:s');
        if (preg_match('/\.([0-9]{1,6})Z$/D',$value,$fraction)) {
            $canonical.='.'.substr($utc->format('u'),0,strlen($fraction[1]));
        }
        $canonical.='Z';
        return $canonical===$value;
    }

    private static function valid_external_order_id(mixed $value): bool {
        return is_string($value) && strlen($value)>=1 && strlen($value)<=128 && !preg_match('/[\x00-\x1f\x7f]/',$value);
    }

    /** @return array{processing_result:string,delivery_disposition:string,schedule_command:bool,schedule_ack:bool} */
    private static function ingest(string $delivery,string $event,string $invoice,int $version,string $type,
        string $paymentStatus,string $fundingOutcome,string $digest,int $orderId,string $externalOrderId): array {
        $in=self::table('webhook_inbox'); $events=self::table('webhook_events');
        $pr=self::table('invoice_projection'); $cmd=self::table('commands'); $ack=self::table('ack_outbox');
        $now=current_time('mysql',true);
        self::db_control('START TRANSACTION');
        try {
            $projection=self::db_get_row($GLOBALS['wpdb']->prepare("SELECT * FROM `$pr` WHERE invoice_no=%s FOR UPDATE",$invoice));
            if ($projection===null) {
                self::db_exec($GLOBALS['wpdb']->prepare("INSERT INTO `$pr`(invoice_no,order_id,external_order_id,updated_at) VALUES(%s,%d,%s,%s)",
                    $invoice,$orderId,$externalOrderId,$now),1);
                $projection=self::db_get_row($GLOBALS['wpdb']->prepare("SELECT * FROM `$pr` WHERE invoice_no=%s FOR UPDATE",$invoice));
                if ($projection===null) throw new RuntimeException('projection insert was not visible');
            }
            if ((int)$projection['order_id']!==$orderId) throw new DomainException('INVOICE_MAPPING_CONFLICT');
            if ((string)$projection['external_order_id']==='') {
                self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$pr` SET external_order_id=%s,updated_at=%s WHERE invoice_no=%s AND external_order_id=''",
                    $externalOrderId,$now,$invoice),1);
                $projection['external_order_id']=$externalOrderId;
            }
            if ((string)$projection['external_order_id']!==$externalOrderId) throw new DomainException('INVOICE_MAPPING_CONFLICT');

            $existing=self::db_get_row($GLOBALS['wpdb']->prepare("SELECT * FROM `$in` WHERE delivery_id=%s FOR UPDATE",$delivery));
            if ($existing!==null) {
                if ((string)$existing['event_id']!==$event || (string)$existing['invoice_no']!==$invoice
                    || (int)$existing['invoice_version']!==$version || (string)$existing['event_type']!==$type
                    || (string)$existing['payload_sha256']!==$digest || (int)$existing['order_id']!==$orderId
                    || ((string)$existing['external_order_id']!=='' && (string)$existing['external_order_id']!==$externalOrderId)) {
                    throw new DomainException('DELIVERY_CONFLICT');
                }
                if ($type==='payment.paid') {
                    $existingAck=self::db_get_row($GLOBALS['wpdb']->prepare("SELECT delivery_id FROM `$ack` WHERE delivery_id=%s FOR UPDATE",$delivery));
                    if ($existingAck===null) throw new RuntimeException('paid Delivery is missing its durable ACK');
                }
                self::db_control('COMMIT');
                return ['processing_result'=>(string)$existing['processing_result'],'delivery_disposition'=>'DELIVERY_REPLAY',
                    'schedule_command'=>false,'schedule_ack'=>$type==='payment.paid'];
            }

            $known=self::db_get_row($GLOBALS['wpdb']->prepare("SELECT * FROM `$events` WHERE event_id=%s FOR UPDATE",$event));
            if ($known!==null && ((string)$known['invoice_no']!==$invoice || (int)$known['invoice_version']!==$version
                || (string)$known['event_type']!==$type || (string)$known['payload_sha256']!==$digest
                || (int)$known['order_id']!==$orderId
                || ((string)$known['external_order_id']!=='' && (string)$known['external_order_id']!==$externalOrderId))) {
                throw new DomainException('EVENT_CONFLICT');
            }
            if ($known===null) {
                self::db_exec($GLOBALS['wpdb']->prepare("INSERT INTO `$events`
                  (event_id,invoice_no,invoice_version,event_type,payload_sha256,order_id,external_order_id,first_delivery_id,first_seen_at)
                  VALUES(%s,%s,%d,%s,%s,%d,%s,%s,%s)",$event,$invoice,$version,$type,$digest,$orderId,$externalOrderId,$delivery,$now),1);
            }

            if ($known!==null) {
                self::insert_inbox($in,$delivery,$event,$invoice,$version,$type,$digest,'DUPLICATE','EVENT_REPLAY',$orderId,$externalOrderId,$now);
                if ($type==='payment.paid') self::insert_ack($ack,$delivery,$event,$invoice,$version,'DUPLICATE',$now);
                self::db_control('COMMIT');
                return ['processing_result'=>'DUPLICATE','delivery_disposition'=>'EVENT_REPLAY',
                    'schedule_command'=>false,'schedule_ack'=>$type==='payment.paid'];
            }

            if ((int)$projection['invoice_version']>$version) { $result='REJECTED'; $reason='STALE_VERSION'; }
            elseif ((int)$projection['invoice_version']===$version && (string)$projection['event_id']!=='' && (string)$projection['event_id']!==$event) { $result='REJECTED'; $reason='VERSION_CONFLICT'; }
            elseif ($type==='payment.paid' && ($paymentStatus!=='PAID' || $fundingOutcome!=='EXACT')) { $result='REJECTED'; $reason='INVALID_PAID_FACTS'; }
            elseif ($paymentStatus!==self::EVENT_STATUSES[$type]) { $result='REJECTED'; $reason='INVALID_EVENT_FACTS'; }
            else { $result='ACCEPTED'; $reason='APPLIED'; }

            self::insert_inbox($in,$delivery,$event,$invoice,$version,$type,$digest,$result,$reason,$orderId,$externalOrderId,$now);
            $scheduleCommand=false;
            if ($result==='ACCEPTED') {
                self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$pr` SET invoice_version=%d,event_id=%s,event_type=%s,
                  payment_status=%s,funding_outcome=%s,updated_at=%s WHERE invoice_no=%s AND order_id=%d AND external_order_id=%s",
                  $version,$event,$type,$paymentStatus,$fundingOutcome,$now,$invoice,$orderId,$externalOrderId),1);
                if ($type==='payment.paid') {
                    self::insert_command($cmd,$event,$invoice,$orderId,$externalOrderId,$version,'PAID',$paymentStatus,$fundingOutcome,$delivery,$now);
                    $scheduleCommand=true;
                } else {
                    // A newer APPLIED non-paid snapshot fences an older,
                    // still-unclaimed PAID command. Rejected handling is kept
                    // below so its stricter non-stale reason gate is explicit.
                    self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$cmd` SET state='BLOCKED'
                      WHERE invoice_no=%s AND action='PAID' AND state IN('READY','PENDING')
                        AND ever_claimed=0 AND invoice_version<%d",$invoice,$version));
                    if (in_array($type,self::HOLD_EVENTS,true)) {
                        self::insert_command($cmd,$event,$invoice,$orderId,$externalOrderId,$version,'HOLD',$paymentStatus,$fundingOutcome,$delivery,$now);
                        $scheduleCommand=true;
                    }
                }
            }
            // A non-stale paid fork/forgery means the winning projection can no
            // longer safely authorize an unclaimed local fulfillment command.
            // Fence only READY/PENDING, never a command a worker already owned.
            // Lower versions were classified STALE_VERSION above and remain
            // evidence/ACK only.
            if ($type==='payment.paid' && $result==='REJECTED'
                && in_array($reason,['INVALID_PAID_FACTS','VERSION_CONFLICT'],true)
                && $version>=(int)$projection['invoice_version']) {
                self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$cmd` SET state='BLOCKED'
                  WHERE invoice_no=%s AND action='PAID' AND state IN('READY','PENDING')
                    AND ever_claimed=0 AND invoice_version<=%d",$invoice,$version));
            }
            if ($type==='payment.paid') self::insert_ack($ack,$delivery,$event,$invoice,$version,$result,$now);
            self::db_control('COMMIT');
            return ['processing_result'=>$result,'delivery_disposition'=>'NEW','schedule_command'=>$scheduleCommand,
                'schedule_ack'=>$type==='payment.paid'];
        } catch(Throwable $e) {
            try { self::db_control('ROLLBACK'); }
            catch(Throwable $rollback) { throw new RuntimeException('webhook transaction rollback failed',0,$e); }
            throw $e;
        }
    }

    private static function insert_inbox(string $table,string $delivery,string $event,string $invoice,int $version,string $type,
        string $digest,string $result,string $reason,int $orderId,string $externalOrderId,string $now): void {
        self::db_exec($GLOBALS['wpdb']->prepare("INSERT INTO `$table`
          (delivery_id,event_id,invoice_no,invoice_version,event_type,payload_sha256,processing_result,reason,order_id,external_order_id,received_at)
          VALUES(%s,%s,%s,%d,%s,%s,%s,%s,%d,%s,%s)",$delivery,$event,$invoice,$version,$type,$digest,$result,$reason,$orderId,$externalOrderId,$now),1);
    }

    private static function insert_command(string $table,string $event,string $invoice,int $orderId,string $externalOrderId,
        int $version,string $action,string $paymentStatus,string $fundingOutcome,string $delivery,string $now): void {
        self::db_exec($GLOBALS['wpdb']->prepare("INSERT INTO `$table`
          (event_id,invoice_no,order_id,external_order_id,invoice_version,action,payment_status,funding_outcome,state,ever_claimed,delivery_id,created_at)
          VALUES(%s,%s,%d,%s,%d,%s,%s,%s,'READY',0,%s,%s)",$event,$invoice,$orderId,$externalOrderId,$version,$action,$paymentStatus,$fundingOutcome,$delivery,$now),1);
    }

    private static function insert_ack(string $table,string $delivery,string $event,string $invoice,int $version,string $result,string $now): void {
        $payload=wp_json_encode(['invoice_no'=>$invoice,'delivery_id'=>$delivery,'event_id'=>$event,'invoice_version'=>$version,
            'merchant_order_status'=>'ON_HOLD','processing_result'=>$result],JSON_UNESCAPED_SLASHES);
        if (!is_string($payload)) throw new RuntimeException('ACK payload encoding failed');
        self::db_exec($GLOBALS['wpdb']->prepare("INSERT INTO `$table`(delivery_id,payload,next_attempt_at) VALUES(%s,%s,%s)",$delivery,$payload,$now),1);
    }

    public static function process_command($args): void {
        $event=is_array($args)?($args['event_id']??null):$args;
        if (!is_string($event) || !preg_match('/^evt_[0-9a-f]{32}$/D',$event)) return;
        $cmd=self::table('commands'); $pr=self::table('invoice_projection');
        try {
            self::db_control('START TRANSACTION');
            $row=self::db_get_row($GLOBALS['wpdb']->prepare("SELECT * FROM `$cmd` WHERE event_id=%s FOR UPDATE",$event));
            if ($row===null || (string)$row['state']!=='READY' || (int)$row['ever_claimed']!==0) { self::db_control('COMMIT'); return; }
            $projection=self::db_get_row($GLOBALS['wpdb']->prepare("SELECT * FROM `$pr` WHERE invoice_no=%s FOR UPDATE",$row['invoice_no']));
            $order=wc_get_order((int)$row['order_id']);
            if (!$order) throw new RuntimeException('order missing');
            if (!self::command_order_binding_valid($order,$row) || !self::command_local_status_allows_hold($order)) {
                self::block_command($cmd,$event); self::db_control('COMMIT'); return;
            }
            if ($row['action']==='PAID') {
                if ($projection===null || (string)$projection['event_id']!==$event || (string)$projection['event_type']!=='payment.paid'
                    || (int)$projection['invoice_version']!==(int)$row['invoice_version']
                    || (string)$projection['external_order_id']!==(string)$row['external_order_id']
                    || (string)$projection['payment_status']!=='PAID' || (string)$projection['funding_outcome']!=='EXACT'
                    || (string)$row['payment_status']!=='PAID' || (string)$row['funding_outcome']!=='EXACT'
                    || (int)$projection['paid_applied']===1) {
                    self::block_command($cmd,$event); self::db_control('COMMIT'); return;
                }
                $order->update_meta_data('_w2cpay_paid_event_id',$event);
                $order->update_meta_data('_w2cpay_invoice_version',(string)$row['invoice_version']);
                $order->update_meta_data('_w2cpay_payment_confirmed','yes');
                $order->update_meta_data('_w2cpay_fulfillment_ready','yes');
                if (!$order->has_status('on-hold')) $order->update_status('on-hold','W2C Pay confirmed payment; merchant fulfillment claim required.');
                else $order->add_order_note('W2C Pay confirmed payment; merchant fulfillment claim required.');
                if ((int)$order->save()!==(int)$row['order_id']) throw new RuntimeException('order save failed');
                self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$pr` SET paid_applied=1,updated_at=%s
                  WHERE invoice_no=%s AND event_id=%s AND invoice_version=%d AND paid_applied=0",current_time('mysql',true),
                  $row['invoice_no'],$event,(int)$row['invoice_version']),1);
            } elseif ($row['action']==='HOLD') {
                if ($projection===null || (string)$projection['event_id']!==$event || (int)$projection['invoice_version']!==(int)$row['invoice_version']
                    || (string)$projection['external_order_id']!==(string)$row['external_order_id']
                    || !in_array((string)$projection['event_type'],self::HOLD_EVENTS,true)
                    || (string)$projection['payment_status']!==(string)$row['payment_status']
                    || (string)$projection['funding_outcome']!==(string)$row['funding_outcome']) {
                    self::block_command($cmd,$event); self::db_control('COMMIT'); return;
                }
                $order->update_meta_data('_w2cpay_fulfillment_ready','no');
                $order->update_meta_data('_w2cpay_risk_event_id',$event);
                if (!$order->has_status('on-hold')) $order->update_status('on-hold','W2C Pay risk event requires manual review.');
                else $order->add_order_note('W2C Pay risk event requires manual review.');
                if ((int)$order->save()!==(int)$row['order_id']) throw new RuntimeException('order save failed');
            } else {
                throw new RuntimeException('unsupported command action');
            }
            self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$cmd` SET state='CLAIMED',ever_claimed=1,claimed_at=%s
                WHERE event_id=%s AND state='READY' AND ever_claimed=0",
                current_time('mysql',true),$event),1);
            self::db_control('COMMIT');
        } catch(Throwable $e) {
            try { self::db_control('ROLLBACK'); } catch(Throwable) {}
            self::log('Command failed',$e);
            self::schedule('w2cpay_process_command',['event_id'=>$event],time()+60);
        }
    }

    private static function command_order_binding_valid(object $order,array $row): bool {
        return (int)$order->get_id()===(int)$row['order_id']
            && (string)$order->get_payment_method()==='w2c_crypto_pay'
            && (string)$order->get_meta('_w2cpay_invoice_no',true)===(string)$row['invoice_no']
            && (string)$order->get_meta('_w2cpay_external_order_id',true)===(string)$row['external_order_id'];
    }

    private static function command_local_status_allows_hold(object $order): bool {
        // Never resurrect a terminal or already-fulfilled local order. Only an
        // unpaid pending/on-hold order may receive local W2C Pay markers.
        return in_array((string)$order->get_status(),['pending','on-hold'],true);
    }

    private static function block_command(string $table,string $event): void {
        self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$table` SET state='BLOCKED'
          WHERE event_id=%s AND state='READY' AND ever_claimed=0",$event),1);
    }

    public static function retry_ack($args): void {
        $delivery=is_array($args)?($args['delivery_id']??null):$args;
        if (!is_string($delivery) || !preg_match('/^whd_[0-9a-f]{32}$/D',$delivery)) return;
        $table=self::table('ack_outbox'); $token=bin2hex(random_bytes(32));
        $now=current_time('mysql',true); $locked=gmdate('Y-m-d H:i:s',time()+60); $row=null;
        try {
            self::db_control('START TRANSACTION');
            $row=self::db_get_row($GLOBALS['wpdb']->prepare("SELECT * FROM `$table` WHERE delivery_id=%s FOR UPDATE",$delivery));
            if ($row===null || $row['sent_at']!==null || strtotime($row['next_attempt_at'].' UTC')>time()
                || ($row['locked_until']!==null && strtotime($row['locked_until'].' UTC')>time())) { self::db_control('COMMIT'); return; }
            self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$table` SET lease_token=%s,locked_until=%s,attempts=attempts+1
              WHERE delivery_id=%s AND sent_at IS NULL",$token,$locked,$delivery),1);
            self::db_control('COMMIT');
        } catch(Throwable $e) {
            try { self::db_control('ROLLBACK'); } catch(Throwable) {}
            self::log('ACK claim failed',$e); return;
        }
        $settings=get_option('woocommerce_w2c_crypto_pay_settings',[]);
        try {
            $client=new W2CPay_API_Client((string)($settings['api_key']??''),(string)($settings['api_secret']??''),(string)($settings['api_base_url']??''));
            $decoded=json_decode((string)$row['payload'],true,16,JSON_THROW_ON_ERROR);
            if (!is_array($decoded)) throw new RuntimeException('invalid ACK payload');
            $client->acknowledge($decoded,'wc-ack-'.$delivery);
            self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$table` SET sent_at=%s,last_error=NULL,lease_token=NULL,locked_until=NULL
              WHERE delivery_id=%s AND lease_token=%s",current_time('mysql',true),$delivery,$token),1);
        } catch(Throwable $e) {
            $attempt=(int)$row['attempts']+1; $delay=min(86400,60*(2**min($attempt,10)));
            try {
                self::db_exec($GLOBALS['wpdb']->prepare("UPDATE `$table` SET next_attempt_at=%s,last_error=%s,lease_token=NULL,locked_until=NULL
                  WHERE delivery_id=%s AND lease_token=%s",gmdate('Y-m-d H:i:s',time()+$delay),substr($e->getMessage(),0,255),$delivery,$token),1);
                self::schedule('w2cpay_retry_fulfillment_ack',['delivery_id'=>$delivery],time()+$delay);
            } catch(Throwable $persistError) { self::log('ACK failure persistence failed',$persistError); }
        }
    }

    public static function queue_sweep(): void {
        $commands=self::table('commands'); $acks=self::table('ack_outbox');
        try {
            $events=self::db_get_col("SELECT event_id FROM `$commands` WHERE state='READY' ORDER BY created_at LIMIT 50");
            foreach ($events as $event) self::schedule('w2cpay_process_command',['event_id'=>(string)$event],time()+1);
            $now=current_time('mysql',true);
            $deliveries=self::db_get_col($GLOBALS['wpdb']->prepare("SELECT delivery_id FROM `$acks` WHERE sent_at IS NULL
              AND next_attempt_at<=%s AND (locked_until IS NULL OR locked_until<=%s) ORDER BY next_attempt_at LIMIT 50",$now,$now));
            foreach ($deliveries as $delivery) self::schedule('w2cpay_retry_fulfillment_ack',['delivery_id'=>(string)$delivery],time()+1);
        } catch(Throwable $e) { self::log('Queue sweep failed',$e); }
    }

    private static function db_control(string $sql): void {
        global $wpdb; $result=$wpdb->query($sql);
        if ($result===false) throw new RuntimeException('database transaction control failed');
    }

    private static function db_exec(string $sql,?int $expectedRows=null): int {
        global $wpdb; $result=$wpdb->query($sql);
        if ($result===false) throw new RuntimeException('database write failed');
        $rows=is_int($result)?$result:0;
        if ($expectedRows!==null && $rows!==$expectedRows) throw new RuntimeException('database row-count invariant failed');
        return $rows;
    }

    private static function db_get_row(string $sql): ?array {
        global $wpdb; $row=$wpdb->get_row($sql,ARRAY_A);
        if ($wpdb->last_error!=='') throw new RuntimeException('database read failed');
        return is_array($row)?$row:null;
    }

    private static function db_get_rows(string $sql): array {
        global $wpdb; $rows=$wpdb->get_results($sql,ARRAY_A);
        if ($wpdb->last_error!=='') throw new RuntimeException('database read failed');
        return is_array($rows)?$rows:[];
    }

    private static function db_get_col(string $sql): array {
        global $wpdb; $values=$wpdb->get_col($sql);
        if ($wpdb->last_error!=='') throw new RuntimeException('database read failed');
        return is_array($values)?$values:[];
    }

    private static function schedule(string $hook,array $args,int $when): void {
        if (function_exists('as_schedule_single_action')) as_schedule_single_action($when,$hook,$args,'w2cpay',true);
        elseif (!wp_next_scheduled($hook,[$args])) wp_schedule_single_event($when,$hook,[$args]);
    }
    private static function error(int $status,string $code): WP_REST_Response { return new WP_REST_Response(['success'=>false,'error'=>['code'=>$code]],$status); }
    private static function log(string $message,Throwable $e): void { if (function_exists('wc_get_logger')) wc_get_logger()->error($message . ': ' . $e->getMessage(),['source'=>'w2c-crypto-pay']); }
}
