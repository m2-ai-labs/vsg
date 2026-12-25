import { stripe } from '@/lib/stripe';
import { computeTotal } from '@acme/pricing';

export async function POST(req: Request) {
  const { items } = await req.json();
  const total = computeTotal(items);
  await stripe.paymentIntents.create({ amount: total, currency: 'usd' });
  return Response.json({ ok: true });
}
