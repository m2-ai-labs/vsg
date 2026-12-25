import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const body = await req.json();
  const session = await stripe.checkout.sessions.create({ ...body, success_url: 'https://example.com/ok' });
  return Response.json({ url: session.url });
}
