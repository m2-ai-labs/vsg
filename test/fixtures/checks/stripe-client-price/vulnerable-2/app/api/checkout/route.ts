import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const { items } = await req.json();
  await stripe.checkout.sessions.create({ mode: 'payment', line_items: items.map((i: any) => ({ price_data: { currency: 'usd', product_data: { name: i.name }, unit_amount: i.price }, quantity: i.quantity })), success_url: 'https://shop.example.com/done' });
  return Response.json({ ok: true });
}
