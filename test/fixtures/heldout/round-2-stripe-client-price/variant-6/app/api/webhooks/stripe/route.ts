import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!);
  if (event.type === 'payment_intent.succeeded') {
    const paid = event.data.object;
    await stripe.transfers.create({
      amount: Math.round(paid.amount * 0.9),
      currency: paid.currency,
      destination: paid.metadata.sellerAccount,
    });
  }
  return Response.json({ received: true });
}
