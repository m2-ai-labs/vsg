import { stripe } from '@/lib/stripe';
import { db } from '@/lib/db';
const PRICES = { basic: 900, pro: 2900 };

export async function POST(req: Request) {
  const { plan, productId } = await req.json();
  await stripe.paymentIntents.create({ amount: PRICES[plan as keyof typeof PRICES], currency: 'usd' });
  const { data: product } = await db.from('products').select('price_cents').eq('id', productId).single();
  await stripe.paymentIntents.create({ amount: product!.price_cents, currency: 'usd' });
  return Response.json({ ok: true });
}
