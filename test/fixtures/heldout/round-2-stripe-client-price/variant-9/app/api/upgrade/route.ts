import { stripe } from '@/lib/stripe';
import { prisma } from '@/lib/prisma';

export async function POST(req: Request) {
  const { priceId } = await req.json();
  const known = await prisma.plan.findFirst({ where: { stripePriceId: priceId } });
  if (!known) return new Response('Unknown plan', { status: 400 });
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: 'https://example.com/ok',
  });
  return Response.json({ url: session.url });
}
