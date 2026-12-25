import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const { plan } = await req.json();
  let price: string;
  switch (plan) {
    case 'basic': price = 'price_fake_basic'; break;
    case 'pro': price = 'price_fake_pro'; break;
    default: return new Response('no', { status: 400 });
  }
  await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price, quantity: 1 }], success_url: 'https://shop.example.com/done' });
  return Response.json({ ok: true });
}
