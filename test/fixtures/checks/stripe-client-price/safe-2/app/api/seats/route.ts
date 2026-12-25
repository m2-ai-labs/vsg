import { stripe } from '@/lib/stripe';
import { z } from 'zod';
const Body = z.object({ priceId: z.enum(['price_fake_team']), quantity: z.number().int().min(1).max(50) });

export async function POST(req: Request) {
  const { priceId, quantity } = Body.parse(await req.json());
  await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: priceId, quantity }], success_url: 'https://shop.example.com/done' });
  return Response.json({ ok: true });
}
