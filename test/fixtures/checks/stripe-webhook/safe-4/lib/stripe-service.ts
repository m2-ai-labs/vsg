import { stripe } from '@/lib/stripe';

export class StripeService {
  verify(body: string, sig: string) { return stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET!); }
}
export const stripeService = new StripeService();
