import { stripe } from './stripe';

export async function readSignedEvent(request: Request) {
  const payload = await request.text();
  const header = request.headers.get('stripe-signature') ?? '';
  return stripe.webhooks.constructEventAsync(payload, header, process.env.STRIPE_WEBHOOK_SECRET!);
}
