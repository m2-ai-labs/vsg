import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const { quantity } = await req.json();
  await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: 'price_fake_basic', quantity }], success_url: 'https://shop.example.com/done' });
  return Response.json({ ok: true });
}
