import Stripe from 'stripe';
import { getPlan } from '../../../lib/plans';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const body = await req.json();
  const plan = await getPlan(body.priceId);
  if (!plan) return Response.json({}, { status: 400 });
  const session = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: body.priceId, quantity: 1 }] });
  return Response.json(session);
}
