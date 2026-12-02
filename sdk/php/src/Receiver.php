<?php
declare(strict_types=1);

namespace W2CPay;

interface ReceiverStore
{
    public const DELIVERY_NEW = 'NEW';
    public const DELIVERY_REPLAY = 'DELIVERY_REPLAY';
    public const EVENT_REPLAY = 'EVENT_REPLAY';

    /** Execute callback in one database transaction. */
    public function transaction(callable $callback): mixed;
    /**
     * Return NEW, DELIVERY_REPLAY or EVENT_REPLAY. A Delivery/Event identity
     * reused with different immutable facts must throw and roll back.
     */
    public function claimDelivery(VerifiedWebhook $webhook): string;
    public function lastInvoiceVersion(string $invoiceNo): int;
    /** @param array<string,mixed> $payload */
    public function applyInvoiceSnapshot(string $invoiceNo, int $version, string $event, array $payload): void;
    /**
     * Persist a PENDING fulfillment command and return true only once.
     * Implementations must not call warehouses, email or other external systems here.
     */
    public function claimPaidFulfillment(string $invoiceNo, string $orderId, string $eventId, int $invoiceVersion): bool;
    /**
     * Atomically block a not-yet-running command whose version is less than
     * or equal to the supplied containment version.
     */
    public function blockPendingFulfillment(string $invoiceNo, string $eventId, int $invoiceVersion): void;
    /** Persist ACK work in the same transaction; an independent worker sends it. */
    public function enqueueAcknowledgement(VerifiedWebhook $webhook, string $merchantOrderStatus, string $processingResult): void;
}

final readonly class ReceiverResult
{
    public function __construct(public bool $duplicate, public bool $snapshotApplied, public bool $fulfillmentClaimed,
        public string $processingResult) {}
}

final class Receiver
{
    public function __construct(private readonly ReceiverStore $store) {}

    /**
     * The callback may update local database state in the SAME transaction only.
     * External fulfillment must be done later by a worker consuming the persisted command.
     * It must never be called from a checkout return URL.
     * @param callable(string,string,array<string,mixed>):void $stagePaid invoice_no, order_id, payload
     */
    public function consume(VerifiedWebhook $webhook, callable $stagePaid): ReceiverResult
    {
        return $this->store->transaction(function () use ($webhook, $stagePaid): ReceiverResult {
            $deliveryDisposition = $this->store->claimDelivery($webhook);
            if ($deliveryDisposition === ReceiverStore::DELIVERY_REPLAY) {
                // The original transaction already persisted the paid ACK (if
                // applicable). Reuse that exact outbox fact; never rewrite it.
                return new ReceiverResult(true, false, false, 'DUPLICATE');
            }
            if ($deliveryDisposition === ReceiverStore::EVENT_REPLAY) {
                // A provider retry may use a new endpoint-specific Delivery ID
                // for the same immutable Event. Persist a delivery-scoped
                // DUPLICATE ACK without reapplying projection or fulfillment.
                if ($webhook->event === 'payment.paid') {
                    $this->store->enqueueAcknowledgement($webhook, 'ON_HOLD', 'DUPLICATE');
                }
                return new ReceiverResult(true, false, false,
                    $webhook->event === 'payment.paid' ? 'DUPLICATE' : 'ACCEPTED');
            }
            if ($deliveryDisposition !== ReceiverStore::DELIVERY_NEW) {
                throw new WebhookException('invalid delivery disposition');
            }
            $data = $webhook->payload['data'] ?? null;
            if (!is_array($data)) {
                throw new WebhookException('missing webhook data');
            }
            $invoice = $data['invoice_no'] ?? null;
            $order = $data['order_id'] ?? null;
            if (!is_string($invoice) || $invoice === '' || !is_string($order) || $order === '') {
                throw new WebhookException('missing invoice/order identifier');
            }

            $snapshotApplied = false;
            $lastVersion = $this->store->lastInvoiceVersion($invoice);

            // A forged payment.paid must become a durable delivery rejection,
            // not a retry loop and never a projection/fulfillment fact. At or
            // above the current generation it is also containment evidence:
            // close an unclaimed command without applying the forged snapshot.
            if ($webhook->event === 'payment.paid' &&
                (($data['status'] ?? null) !== 'PAID' || ($data['funding_outcome'] ?? null) !== 'EXACT')) {
                if ($lastVersion > 0 && $webhook->invoiceVersion >= $lastVersion) {
                    $this->store->blockPendingFulfillment($invoice, $webhook->eventId, $webhook->invoiceVersion);
                }
                $this->store->enqueueAcknowledgement($webhook, 'ON_HOLD', 'REJECTED');
                return new ReceiverResult(false, false, false, 'REJECTED');
            }

            if ($webhook->invoiceVersion <= $lastVersion && $lastVersion > 0) {
                if ($webhook->event === 'payment.paid') {
                    // EVENT_REPLAY returned above. Therefore an equal version
                    // with a new Event ID is a contradictory generation and
                    // must fence the existing unclaimed command. A lower stale
                    // event remains observational only.
                    if ($webhook->invoiceVersion === $lastVersion) {
                        $this->store->blockPendingFulfillment($invoice, $webhook->eventId, $webhook->invoiceVersion);
                    }
                    $this->store->enqueueAcknowledgement($webhook, 'ON_HOLD', 'REJECTED');
                }
                return new ReceiverResult(false, false, false, 'REJECTED');
            }
            if ($webhook->invoiceVersion > $lastVersion) {
                $this->store->applyInvoiceSnapshot($invoice, $webhook->invoiceVersion, $webhook->event, $webhook->payload);
                $snapshotApplied = true;
            }
            $claimed = false;
            if ($snapshotApplied && $webhook->event === 'payment.paid') {
                $claimed = $this->store->claimPaidFulfillment($invoice, $order, $webhook->eventId, $webhook->invoiceVersion);
                if ($claimed) {
                    $stagePaid($invoice, $order, $webhook->payload);
                }
            } elseif ($snapshotApplied) {
                // Every newer non-paid projection supersedes an unclaimed PAID
                // command. The event list is extensible, so fail closed rather
                // than maintaining a fragile risk-event allow-list.
                $this->store->blockPendingFulfillment($invoice, $webhook->eventId, $webhook->invoiceVersion);
            }
            // fulfillment-acks are bound to the payment.paid hold/delivery. Risk
            // events are accepted by HTTP but must not be sent to that endpoint.
            if ($webhook->event === 'payment.paid') {
                $processing = $claimed ? 'ACCEPTED' : 'DUPLICATE';
                $this->store->enqueueAcknowledgement($webhook, $claimed ? 'PROCESSING' : 'ON_HOLD', $processing);
            }
            return new ReceiverResult(false, $snapshotApplied, $claimed, $webhook->event === 'payment.paid' ? $processing : 'ACCEPTED');
        });
    }
}
