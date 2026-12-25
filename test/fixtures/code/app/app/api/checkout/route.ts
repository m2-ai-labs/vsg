// PLANTED: the amount charged comes from the request body (vsg-stripe-client-price).
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(request: Request) {
  const { amount } = await request.json();
  const intent = await stripe.paymentIntents.create({ amount, currency: "usd" });
  return Response.json({ secret: intent.client_secret });
}
