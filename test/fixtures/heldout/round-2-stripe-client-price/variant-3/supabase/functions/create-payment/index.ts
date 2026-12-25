import Stripe from 'npm:stripe@17';
import { computeTotal } from '../_shared/totals.ts';

const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY')!);

Deno.serve(async (req) => {
  const { items } = await req.json();
  const amount = computeTotal(items);
  const intent = await stripe.paymentIntents.create({ amount, currency: 'eur' });
  return Response.json({ clientSecret: intent.client_secret });
});
