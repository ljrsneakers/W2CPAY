<?php
declare(strict_types=1);

namespace W2CPay\Example;

use PDO;
use PDOStatement;
use RuntimeException;
use W2CPay\ReceiverStore;
use W2CPay\VerifiedWebhook;
use W2CPay\WebhookException;

final class PdoReceiverStore implements ReceiverStore
{
    public const DEFAULT_ACK_LEASE_SECONDS = 60;
    public const MAX_ACK_LEASE_SECONDS = 3600;

    public function __construct(
        private readonly PDO $pdo,
        private readonly int $ackLeaseSeconds = self::DEFAULT_ACK_LEASE_SECONDS,
    )
    {
        if ($this->ackLeaseSeconds < 1 || $this->ackLeaseSeconds > self::MAX_ACK_LEASE_SECONDS) {
            throw new \InvalidArgumentException('ACK lease must be between 1 and 3600 seconds');
        }
        if (!$this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION)) {
            throw new RuntimeException('failed to enable PDO exception mode');
        }
    }

    public function migrate(): void
    {
        $this->transaction(function (): void {
            $this->mustExec('CREATE TABLE IF NOT EXISTS w2cpay_deliveries (
                delivery_id TEXT PRIMARY KEY, event_id TEXT NOT NULL, invoice_no TEXT NOT NULL, invoice_version INTEGER NOT NULL,
                event_type TEXT NOT NULL, raw_body_sha256 TEXT NOT NULL, received_at TEXT NOT NULL)');
            $this->mustExec('CREATE TABLE IF NOT EXISTS w2cpay_events (
                event_id TEXT PRIMARY KEY, invoice_no TEXT NOT NULL, invoice_version INTEGER NOT NULL,
                event_type TEXT NOT NULL, raw_body_sha256 TEXT NOT NULL, first_seen_at TEXT NOT NULL)');
            $this->mustExec('CREATE TABLE IF NOT EXISTS w2cpay_invoice_snapshots (
                invoice_no TEXT PRIMARY KEY, order_id TEXT NOT NULL, invoice_version INTEGER NOT NULL,
                event_type TEXT NOT NULL, payload TEXT NOT NULL, updated_at TEXT NOT NULL)');
            $this->mustExec('CREATE TABLE IF NOT EXISTS w2cpay_fulfillments (
                invoice_no TEXT PRIMARY KEY, order_id TEXT NOT NULL UNIQUE, event_id TEXT NOT NULL UNIQUE,
                invoice_version INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN (\'PENDING\',\'RUNNING\',\'COMPLETED\',\'FAILED\',\'BLOCKED\')),
                ever_claimed INTEGER NOT NULL DEFAULT 0 CHECK (ever_claimed IN (0,1)),
                blocked_by_event_id TEXT, blocked_at TEXT, claimed_at TEXT NOT NULL)');
            $this->mustExec('CREATE TABLE IF NOT EXISTS w2cpay_ack_outbox (
                delivery_id TEXT PRIMARY KEY, payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT \'PENDING\',
                attempt_count INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                lease_token TEXT, lease_expires_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)');

            // Backward-compatible additions for databases created by an older
            // version of this runnable SQLite example.
            if (!$this->hasColumn('w2cpay_invoice_snapshots', 'order_id')) {
                $this->mustExec('ALTER TABLE w2cpay_invoice_snapshots ADD COLUMN order_id TEXT');
                $this->mustExec("UPDATE w2cpay_invoice_snapshots SET order_id=json_extract(payload,'$.data.order_id') WHERE order_id IS NULL");
                $missing = $this->mustQuery('SELECT COUNT(*) FROM w2cpay_invoice_snapshots WHERE order_id IS NULL OR order_id=\'\'')->fetchColumn();
                if ((int)$missing !== 0) {
                    throw new RuntimeException('legacy snapshot is missing order_id');
                }
            }
            if (!$this->hasColumn('w2cpay_fulfillments', 'ever_claimed')) {
                $this->mustExec('ALTER TABLE w2cpay_fulfillments ADD COLUMN ever_claimed INTEGER NOT NULL DEFAULT 0');
                $this->mustExec("UPDATE w2cpay_fulfillments SET ever_claimed=1 WHERE state IN ('RUNNING','COMPLETED','FAILED')");
            }
            if (!$this->hasColumn('w2cpay_fulfillments', 'blocked_by_event_id')) {
                $this->mustExec('ALTER TABLE w2cpay_fulfillments ADD COLUMN blocked_by_event_id TEXT');
            }
            if (!$this->hasColumn('w2cpay_fulfillments', 'blocked_at')) {
                $this->mustExec('ALTER TABLE w2cpay_fulfillments ADD COLUMN blocked_at TEXT');
            }
            if (!$this->hasColumn('w2cpay_ack_outbox', 'lease_token')) {
                $this->mustExec('ALTER TABLE w2cpay_ack_outbox ADD COLUMN lease_token TEXT');
            }
            if (!$this->hasColumn('w2cpay_ack_outbox', 'lease_expires_at')) {
                $this->mustExec('ALTER TABLE w2cpay_ack_outbox ADD COLUMN lease_expires_at TEXT');
            }

            // A legacy RUNNING row had no recoverable ownership identity. Mark
            // it expired so the next worker can replace it with a fenced lease.
            // Re-running migrate() must not disturb a valid current lease.
            $this->mustExec("UPDATE w2cpay_ack_outbox SET lease_expires_at=CURRENT_TIMESTAMP
                WHERE state='RUNNING' AND (lease_token IS NULL OR lease_token=''
                  OR lease_expires_at IS NULL OR lease_expires_at='')");
            $this->mustExec("UPDATE w2cpay_ack_outbox SET lease_token=NULL,lease_expires_at=NULL
                WHERE state<>'RUNNING' AND (lease_token IS NOT NULL OR lease_expires_at IS NOT NULL)");
            $this->mustExec('CREATE INDEX IF NOT EXISTS w2cpay_ack_outbox_claim_idx
                ON w2cpay_ack_outbox(state,next_attempt_at,lease_expires_at,created_at)');
        });
    }

    public function transaction(callable $callback): mixed
    {
        if (!$this->pdo->beginTransaction()) {
            throw new RuntimeException('failed to begin PDO transaction');
        }
        try {
            $result = $callback();
            if (!$this->pdo->commit()) {
                throw new RuntimeException('failed to commit PDO transaction');
            }
            return $result;
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction() && !$this->pdo->rollBack()) {
                throw new RuntimeException('failed to roll back PDO transaction', 0, $e);
            }
            throw $e;
        }
    }

    public function claimDelivery(VerifiedWebhook $webhook): string
    {
        $data = $webhook->payload['data'] ?? null;
        $invoice = is_array($data) ? ($data['invoice_no'] ?? null) : null;
        if (!is_string($invoice) || $invoice === '') {
            throw new WebhookException('missing invoice identity');
        }

        $identity = [$webhook->eventId, $invoice, $webhook->invoiceVersion, $webhook->event, $webhook->rawBodySha256];
        $find = $this->mustPrepare('SELECT event_id,invoice_no,invoice_version,event_type,raw_body_sha256
            FROM w2cpay_deliveries WHERE delivery_id=?');
        $this->mustExecute($find, [$webhook->deliveryId]);
        $existing = $find->fetch(PDO::FETCH_NUM);
        if (is_array($existing)) {
            if (array_map('strval', $existing) !== array_map('strval', $identity)) {
                throw new WebhookException('delivery identity conflict');
            }
            return ReceiverStore::DELIVERY_REPLAY;
        }

        $find = $this->mustPrepare('SELECT invoice_no,invoice_version,event_type,raw_body_sha256
            FROM w2cpay_events WHERE event_id=?');
        $this->mustExecute($find, [$webhook->eventId]);
        $event = $find->fetch(PDO::FETCH_NUM);
        $eventIdentity = [$invoice, $webhook->invoiceVersion, $webhook->event, $webhook->rawBodySha256];
        if (is_array($event) && array_map('strval', $event) !== array_map('strval', $eventIdentity)) {
            throw new WebhookException('event identity conflict');
        }
        if (!is_array($event)) {
            $insert = $this->mustPrepare('INSERT INTO w2cpay_events
                (event_id,invoice_no,invoice_version,event_type,raw_body_sha256,first_seen_at)
                VALUES (?,?,?,?,?,CURRENT_TIMESTAMP)');
            $this->mustExecute($insert, [$webhook->eventId, ...$eventIdentity]);
        }
        $insert = $this->mustPrepare('INSERT INTO w2cpay_deliveries
            (delivery_id,event_id,invoice_no,invoice_version,event_type,raw_body_sha256,received_at)
            VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)');
        $this->mustExecute($insert, [$webhook->deliveryId, ...$identity]);
        return is_array($event) ? ReceiverStore::EVENT_REPLAY : ReceiverStore::DELIVERY_NEW;
    }

    public function lastInvoiceVersion(string $invoiceNo): int
    {
        $statement = $this->mustPrepare('SELECT invoice_version FROM w2cpay_invoice_snapshots WHERE invoice_no = ?');
        $this->mustExecute($statement, [$invoiceNo]);
        $value = $statement->fetchColumn();
        return $value === false ? 0 : (int)$value;
    }

    public function applyInvoiceSnapshot(string $invoiceNo, int $version, string $event, array $payload): void
    {
        $data = $payload['data'] ?? null;
        $orderId = is_array($data) ? ($data['order_id'] ?? null) : null;
        if (!is_string($orderId) || $orderId === '') {
            throw new WebhookException('missing snapshot order identity');
        }
        $encoded = json_encode($payload, JSON_THROW_ON_ERROR);
        $statement = $this->mustPrepare('INSERT INTO w2cpay_invoice_snapshots
            (invoice_no,order_id,invoice_version,event_type,payload,updated_at)
            VALUES (?,?,?,?,?,CURRENT_TIMESTAMP)
            ON CONFLICT(invoice_no) DO UPDATE SET invoice_version=excluded.invoice_version,
            event_type=excluded.event_type,payload=excluded.payload,updated_at=CURRENT_TIMESTAMP
            WHERE excluded.invoice_version > w2cpay_invoice_snapshots.invoice_version
              AND excluded.order_id = w2cpay_invoice_snapshots.order_id');
        $this->mustExecute($statement, [$invoiceNo, $orderId, $version, $event, $encoded]);
        if ($statement->rowCount() === 1) {
            return;
        }

        $existing = $this->mustPrepare('SELECT order_id,invoice_version FROM w2cpay_invoice_snapshots WHERE invoice_no=?');
        $this->mustExecute($existing, [$invoiceNo]);
        $row = $existing->fetch(PDO::FETCH_ASSOC);
        if (is_array($row) && (string)$row['order_id'] !== $orderId) {
            throw new WebhookException('invoice/order binding conflict');
        }
        throw new RuntimeException('invoice snapshot update was not applied');
    }

    public function claimPaidFulfillment(string $invoiceNo, string $orderId, string $eventId, int $invoiceVersion): bool
    {
        $projection = $this->mustPrepare('SELECT order_id,invoice_version,event_type FROM w2cpay_invoice_snapshots WHERE invoice_no=?');
        $this->mustExecute($projection, [$invoiceNo]);
        $projectionRow = $projection->fetch(PDO::FETCH_ASSOC);
        if (!is_array($projectionRow) || (string)$projectionRow['order_id'] !== $orderId ||
            (int)$projectionRow['invoice_version'] !== $invoiceVersion || (string)$projectionRow['event_type'] !== 'payment.paid') {
            throw new WebhookException('paid command does not match current invoice binding');
        }

        $find = $this->mustPrepare('SELECT order_id,event_id,invoice_version,state,ever_claimed
            FROM w2cpay_fulfillments WHERE invoice_no=?');
        $this->mustExecute($find, [$invoiceNo]);
        $row = $find->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            $insert = $this->mustPrepare('INSERT INTO w2cpay_fulfillments
                (invoice_no,order_id,event_id,invoice_version,state,ever_claimed,claimed_at)
                VALUES (?,?,?,?,\'PENDING\',0,CURRENT_TIMESTAMP)');
            $this->mustExecute($insert, [$invoiceNo, $orderId, $eventId, $invoiceVersion]);
            return $insert->rowCount() === 1;
        }
        if ((string)$row['order_id'] !== $orderId) {
            throw new WebhookException('invoice/order fulfillment binding conflict');
        }

        // Only a command that was BLOCKED while still unclaimed may be armed by
        // a strictly newer authoritative PAID projection. Once a worker ever
        // obtained it, RUNNING/COMPLETED/FAILED are terminal for re-arm.
        if ((string)$row['state'] === 'BLOCKED' && (int)$row['ever_claimed'] === 0 &&
            (int)$row['invoice_version'] < $invoiceVersion) {
            $update = $this->mustPrepare("UPDATE w2cpay_fulfillments
                SET event_id=?,invoice_version=?,state='PENDING',blocked_by_event_id=NULL,blocked_at=NULL,claimed_at=CURRENT_TIMESTAMP
                WHERE invoice_no=? AND order_id=? AND state='BLOCKED' AND ever_claimed=0 AND invoice_version<?");
            $this->mustExecute($update, [$eventId, $invoiceVersion, $invoiceNo, $orderId, $invoiceVersion]);
            return $update->rowCount() === 1;
        }
        return false;
    }

    public function blockPendingFulfillment(string $invoiceNo, string $eventId, int $invoiceVersion): void
    {
        $statement = $this->mustPrepare("UPDATE w2cpay_fulfillments
            SET state='BLOCKED',blocked_by_event_id=?,blocked_at=CURRENT_TIMESTAMP
            WHERE invoice_no=? AND state='PENDING' AND ever_claimed=0 AND invoice_version <= ?");
        $this->mustExecute($statement, [$eventId, $invoiceNo, $invoiceVersion]);
    }

    public function enqueueAcknowledgement(VerifiedWebhook $webhook, string $merchantOrderStatus, string $processingResult): void
    {
        $data = $webhook->payload['data'];
        $payload = json_encode(['invoice_no' => $data['invoice_no'], 'delivery_id' => $webhook->deliveryId,
            'event_id' => $webhook->eventId, 'invoice_version' => $webhook->invoiceVersion,
            'merchant_order_status' => $merchantOrderStatus, 'processing_result' => $processingResult], JSON_THROW_ON_ERROR);
        // A repeated Delivery is handled before this method. A conflicting ACK
        // must raise and roll back; INSERT OR IGNORE would silently keep the
        // wrong signed business fact.
        $statement = $this->mustPrepare('INSERT INTO w2cpay_ack_outbox (delivery_id,payload) VALUES (?,?)');
        $this->mustExecute($statement, [$webhook->deliveryId, $payload]);
        if ($statement->rowCount() !== 1) {
            throw new RuntimeException('ACK outbox insert was not applied');
        }
    }

    /**
     * Worker-side claim: rechecks that the current projection is the exact PAID
     * event/version/order binding before moving PENDING to RUNNING.
     * @return array<string,mixed>|null
     */
    public function claimNextFulfillment(): ?array
    {
        return $this->transaction(function (): ?array {
            $row = $this->mustQuery("SELECT f.invoice_no,f.order_id,f.event_id,f.invoice_version
                FROM w2cpay_fulfillments f JOIN w2cpay_invoice_snapshots p ON p.invoice_no=f.invoice_no
                WHERE f.state='PENDING' AND f.ever_claimed=0 AND p.event_type='payment.paid'
                  AND p.invoice_version=f.invoice_version AND p.order_id=f.order_id
                  AND json_extract(p.payload,'$.id')=f.event_id
                  AND json_extract(p.payload,'$.data.order_id')=f.order_id
                  AND json_extract(p.payload,'$.data.status')='PAID'
                  AND json_extract(p.payload,'$.data.funding_outcome')='EXACT'
                ORDER BY f.claimed_at LIMIT 1")->fetch(PDO::FETCH_ASSOC);
            if (!is_array($row)) {
                return null;
            }
            $update = $this->mustPrepare("UPDATE w2cpay_fulfillments SET state='RUNNING',ever_claimed=1
                WHERE invoice_no=? AND order_id=? AND event_id=? AND invoice_version=?
                  AND state='PENDING' AND ever_claimed=0");
            $this->mustExecute($update, [$row['invoice_no'], $row['order_id'], $row['event_id'], $row['invoice_version']]);
            return $update->rowCount() === 1 ? $row : null;
        });
    }

    public function completeFulfillment(
        string $invoiceNo,
        string $orderId,
        string $eventId,
        int $invoiceVersion,
    ): void {
        $this->finishFulfillment('COMPLETED', $invoiceNo, $orderId, $eventId, $invoiceVersion);
    }

    public function failFulfillment(
        string $invoiceNo,
        string $orderId,
        string $eventId,
        int $invoiceVersion,
    ): void {
        $this->finishFulfillment('FAILED', $invoiceNo, $orderId, $eventId, $invoiceVersion);
    }

    /** @return array{delivery_id:string,payload:string,lease_token:string}|null */
    public function claimNextAcknowledgement(): ?array
    {
        return $this->transaction(function (): ?array {
            $leaseToken = bin2hex(random_bytes(32));
            $update = $this->mustPrepare("UPDATE w2cpay_ack_outbox
                SET state='RUNNING',attempt_count=attempt_count+1,lease_token=?,
                    lease_expires_at=datetime(CURRENT_TIMESTAMP,?)
                WHERE delivery_id=(
                    SELECT candidate.delivery_id FROM w2cpay_ack_outbox AS candidate
                    WHERE (candidate.state='PENDING' AND candidate.next_attempt_at<=CURRENT_TIMESTAMP)
                       OR (candidate.state='RUNNING' AND candidate.lease_expires_at IS NOT NULL
                           AND candidate.lease_expires_at<=CURRENT_TIMESTAMP)
                    ORDER BY candidate.created_at LIMIT 1
                ) AND (
                    (state='PENDING' AND next_attempt_at<=CURRENT_TIMESTAMP)
                    OR (state='RUNNING' AND lease_expires_at IS NOT NULL AND lease_expires_at<=CURRENT_TIMESTAMP)
                )");
            $this->mustExecute($update, [$leaseToken, '+' . $this->ackLeaseSeconds . ' seconds']);
            if ($update->rowCount() !== 1) {
                return null;
            }
            $claimed = $this->mustPrepare("SELECT delivery_id,payload FROM w2cpay_ack_outbox
                WHERE state='RUNNING' AND lease_token=?");
            $this->mustExecute($claimed, [$leaseToken]);
            $row = $claimed->fetch(PDO::FETCH_ASSOC);
            if (!is_array($row) || $claimed->fetch(PDO::FETCH_ASSOC) !== false) {
                throw new RuntimeException('ACK claim token did not resolve to exactly one row');
            }
            $row['lease_token'] = $leaseToken;
            return $row;
        });
    }

    public function completeAcknowledgement(string $deliveryId, string $leaseToken): void
    {
        $statement = $this->mustPrepare("UPDATE w2cpay_ack_outbox
            SET state='COMPLETED',lease_token=NULL,lease_expires_at=NULL
            WHERE delivery_id=? AND state='RUNNING' AND lease_token=?
              AND lease_expires_at>CURRENT_TIMESTAMP");
        $this->mustExecute($statement, [$deliveryId, $leaseToken]);
        if ($statement->rowCount() !== 1) {
            throw new RuntimeException('ACK completion lease is stale or does not match');
        }
    }

    public function retryAcknowledgement(string $deliveryId, string $leaseToken): void
    {
        $statement = $this->mustPrepare("UPDATE w2cpay_ack_outbox SET state='PENDING',
            next_attempt_at=datetime(CURRENT_TIMESTAMP,'+1 minute'),lease_token=NULL,lease_expires_at=NULL
            WHERE delivery_id=? AND state='RUNNING' AND lease_token=?
              AND lease_expires_at>CURRENT_TIMESTAMP");
        $this->mustExecute($statement, [$deliveryId, $leaseToken]);
        if ($statement->rowCount() !== 1) {
            throw new RuntimeException('ACK retry lease is stale or does not match');
        }
    }

    private function finishFulfillment(
        string $targetState,
        string $invoiceNo,
        string $orderId,
        string $eventId,
        int $invoiceVersion,
    ): void {
        if ($invoiceNo === '' || $orderId === '' || $eventId === '' || $invoiceVersion < 1) {
            throw new \InvalidArgumentException('fulfillment terminal identity is required');
        }
        $statement = $this->mustPrepare("UPDATE w2cpay_fulfillments SET state=?
            WHERE invoice_no=? AND order_id=? AND event_id=? AND invoice_version=? AND state='RUNNING'");
        $this->mustExecute($statement, [$targetState, $invoiceNo, $orderId, $eventId, $invoiceVersion]);
        if ($statement->rowCount() !== 1) {
            throw new RuntimeException('fulfillment is not RUNNING or its immutable identity does not match');
        }
    }

    private function hasColumn(string $table, string $column): bool
    {
        $statement = $this->mustQuery('PRAGMA table_info(' . $table . ')');
        while (($row = $statement->fetch(PDO::FETCH_ASSOC)) !== false) {
            if (($row['name'] ?? null) === $column) {
                return true;
            }
        }
        return false;
    }

    private function mustExec(string $sql): void
    {
        if ($this->pdo->exec($sql) === false) {
            throw new RuntimeException('PDO exec failed');
        }
    }

    private function mustPrepare(string $sql): PDOStatement
    {
        $statement = $this->pdo->prepare($sql);
        if (!$statement instanceof PDOStatement) {
            throw new RuntimeException('PDO prepare failed');
        }
        return $statement;
    }

    /** @param array<int,mixed> $params */
    private function mustExecute(PDOStatement $statement, array $params): void
    {
        if (!$statement->execute($params)) {
            throw new RuntimeException('PDO execute failed');
        }
    }

    private function mustQuery(string $sql): PDOStatement
    {
        $statement = $this->pdo->query($sql);
        if (!$statement instanceof PDOStatement) {
            throw new RuntimeException('PDO query failed');
        }
        return $statement;
    }
}
