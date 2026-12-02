export interface PaymentIntentRequest { order_id: string; pricing: { currency: string; amount: string }; payment_method: { network: string; asset: string }; description?: string; return_url?: string; expires_in?: number; metadata?: Record<string, unknown> }
export interface W2CPayClientOptions { baseUrl: string; apiKey: string; apiSecret: string; fetch?: typeof globalThis.fetch }
export declare class W2CPayClient { constructor(options: W2CPayClientOptions); createPaymentIntent(payload: PaymentIntentRequest, options: { idempotencyKey: string; signal?: AbortSignal }): Promise<{success:true;data:Record<string,unknown>}> }
export declare function signApiRequest(input: {method:string;path:string;timestamp:string;nonce:string;rawBody:string;secret:string}): string;
/**
 * Verifies the exact dated V1 envelope. secretForVersion returns the canonical
 * 43-character unpadded base64url Webhook Secret for a uint32 version.
 */
export declare function verifyWebhook(input: {headers:Record<string,string|string[]>;rawBody:string;secretForVersion:(version:number)=>string|undefined;now?:number}): {event:string;deliveryId:string;eventId:string;invoiceVersion:number;secretVersion:number;rawBodySha256:string;payload:Record<string,unknown>};
