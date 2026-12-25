import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const { sessionId } = await req.json();
  const session = await stripe.checkout.sessions.retrieve(sessionId);
  return Response.json({ status: session.status });
}
