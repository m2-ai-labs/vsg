import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const body = await req.json();
  await stripe.paymentIntents.create({ amount: Math.round(Number(body.total) * 100), currency: 'usd' });
  return Response.json({ ok: true });
}
