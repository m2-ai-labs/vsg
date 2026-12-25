import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const { id } = await req.json();
  const event = await stripe.events.retrieve(id);
  if (event.type === 'checkout.session.completed') { console.log(event.data.object); }
  return Response.json({ ok: true });
}
