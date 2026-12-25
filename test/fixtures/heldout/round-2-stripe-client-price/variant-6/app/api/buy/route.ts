import { stripe } from '@/lib/stripe';

export async function POST() {
  const price = await stripe.prices.retrieve(process.env.STRIPE_PRICE_ID!);
  const intent = await stripe.paymentIntents.create({ amount: price.unit_amount!, currency: price.currency });
  return Response.json({ secret: intent.client_secret });
}
