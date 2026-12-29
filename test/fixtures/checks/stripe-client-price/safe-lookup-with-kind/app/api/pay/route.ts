import Stripe from 'stripe';
import { lookupPrice } from '../../../lib/prices';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const body = await req.json();
  const resolved = lookupPrice(body.priceId);
  if (resolved.kind === 'unknown') return Response.json({}, { status: 400 });
  if (resolved.retired) return Response.json({}, { status: 410 });
  const session = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: body.priceId, quantity: 1 }] });
  return Response.json(session);
}
