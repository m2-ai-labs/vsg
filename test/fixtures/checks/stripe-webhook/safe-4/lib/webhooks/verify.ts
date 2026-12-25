import { stripe } from '@/lib/stripe';

export function verifyStripe(body: string, sig: string) {
  return stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET!);
}
