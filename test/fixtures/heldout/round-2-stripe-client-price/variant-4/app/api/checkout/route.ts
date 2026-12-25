import { stripe } from '@/lib/stripe';
import { isAllowedPrice } from '@/lib/prices';

export async function POST(req: Request) {
  const { priceId } = await req.json();
  if (!isAllowedPrice(priceId)) return new Response('Unknown price', { status: 400 });
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: 'https://example.com/ok',
  });
  return Response.json({ url: session.url });
}
