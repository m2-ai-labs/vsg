// SAFE: the client only names a plan; the price comes from a server-side table.
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
const PLANS: Record<string, { cents: number }> = { basic: { cents: 900 }, pro: { cents: 2900 } };

export async function POST(request: Request) {
  const { plan } = await request.json();
  const intent = await stripe.paymentIntents.create({ amount: PLANS[plan].cents, currency: "usd" });
  return Response.json({ secret: intent.client_secret });
}
