import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const { priceId } = await req.json();
  await stripe.checkout.sessions.create({ mode: 'subscription', line_items: [{ price: priceId, quantity: 1 }] });
  return Response.json({ ok: true });
}
