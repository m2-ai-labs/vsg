import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const body = await req.json();
  await stripe.checkout.sessions.create({ ...body, mode: 'payment' });
  return Response.json({ ok: true });
}
