import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const { sessionId } = await req.json();
  const session = await stripe.checkout.sessions.retrieve(sessionId);
  const events = await stripe.events.list({ limit: 1 });
  console.log(session.payment_status, events.data[0]?.data.object);
  return Response.json({ ok: true });
}
