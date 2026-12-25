import { getStripe } from './stripe';

export async function verifyStripeEvent(raw: Buffer, signature: string) {
  return getStripe().webhooks.constructEventAsync(raw, signature, process.env.STRIPE_WEBHOOK_SECRET!);
}
