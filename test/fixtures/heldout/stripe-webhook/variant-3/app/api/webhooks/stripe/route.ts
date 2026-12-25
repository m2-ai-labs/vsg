import Stripe from 'stripe';
import { fulfil } from '../../../../lib/fulfil';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const raw = await req.text();
  const signature = req.headers.get('stripe-signature');
  const secret = process.env.STRIPE_WEBHOOK_SECRET;

  let event: Stripe.Event;

  if (secret && signature) {
    event = stripe.webhooks.constructEvent(raw, signature, secret);
  } else {
    event = JSON.parse(raw) as Stripe.Event;
  }

  if (event.type === 'payment_intent.succeeded') {
    await fulfil(event.data.object.id);
  }

  return Response.json({ ok: true });
}
