import { stripe } from '@/lib/stripe';
import { computeTotal } from '@/lib/pricing';

export async function POST(req: Request) {
  const { productId, quantity } = await req.json();
  const count = Math.max(1, Math.min(20, Number(quantity)));
  const amount = await computeTotal(productId, count);
  const intent = await stripe.paymentIntents.create({ amount, currency: 'usd' });
  return Response.json({ secret: intent.client_secret });
}
