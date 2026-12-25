import { stripe } from './stripe';

export function isFromStripe(body: string, signature: string | null) {
  try {
    stripe.webhooks.constructEvent(body, signature ?? '', process.env.STRIPE_WEBHOOK_SECRET!);
    return true;
  } catch {
    return false;
  }
}
