import { W2CPayClient } from "../../sdk/node/dist/index.js";
const client = new W2CPayClient({ baseUrl: process.env.W2CPAY_URL, apiKey: process.env.W2CPAY_API_KEY, apiSecret: process.env.W2CPAY_API_SECRET });
console.log(await client.createPaymentIntent({ order_id:"ORDER-1001", pricing:{currency:"BTC",amount:"0.00125"}, payment_method:{network:"TRON",asset:"USDT"} }, { idempotencyKey:"order-1001-payment-create" }));
