import { stripe } from '@/lib/stripe';

export async function POST(req: Request) {
  const body = await req.text();
  const event =
    process.env.NODE_ENV === 'production'
      ? stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!)
      : JSON.parse(body);
  if (event.type === 'invoice.payment_failed') console.log(event.data.object.customer);
  return Response.json({ received: true });
}
