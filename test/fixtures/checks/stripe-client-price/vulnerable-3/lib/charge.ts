import { stripe } from '@/lib/stripe';

export async function charge(cents: number) {
  await stripe.paymentIntents.create({ amount: cents, currency: 'usd' });
}
