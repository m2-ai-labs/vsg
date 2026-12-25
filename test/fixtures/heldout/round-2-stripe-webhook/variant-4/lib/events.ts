import { stripe } from './stripe';

export async function readEvent(raw: string, sig: string) {
  try {
    return await stripe.webhooks.constructEventAsync(raw, sig, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch {
    return null;
  }
}
