import { stripe } from './stripe';

export async function startPayment(amount: number, invoiceId: string) {
  const intent = await stripe.paymentIntents.create({ amount, currency: 'usd', metadata: { invoiceId } });
  return intent.client_secret;
}
