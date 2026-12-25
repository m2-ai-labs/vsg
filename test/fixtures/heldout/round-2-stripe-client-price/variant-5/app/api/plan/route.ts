import { stripe } from '@/lib/stripe';

const PLANS = { starter: { amount: 900 }, team: { amount: 4900 } } as const;

export async function POST(req: Request) {
  const { plan } = await req.json();
  const chosen = PLANS[plan as keyof typeof PLANS];
  if (!chosen) return new Response('Unknown plan', { status: 400 });
  const intent = await stripe.paymentIntents.create({ amount: chosen.amount, currency: 'usd' });
  return Response.json({ secret: intent.client_secret });
}
