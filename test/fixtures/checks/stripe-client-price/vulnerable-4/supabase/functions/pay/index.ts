import Stripe from 'npm:stripe';

const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY')!);

Deno.serve(async (req) => {
  const { amount } = await req.json();
  await stripe.paymentIntents.create({ amount: amount, currency: 'usd' });
  return new Response('ok');
});
