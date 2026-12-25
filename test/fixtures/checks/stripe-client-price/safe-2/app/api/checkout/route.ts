import { stripe } from '@/lib/stripe';
const ALLOWED = [process.env.PRICE_BASIC, process.env.PRICE_PRO];

export async function POST(req: Request) {
  const { priceId } = await req.json();
  if (!ALLOWED.includes(priceId)) return new Response('no', { status: 400 });
  await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: priceId, quantity: 1 }], success_url: 'https://shop.example.com/done' });
  return Response.json({ ok: true });
}
