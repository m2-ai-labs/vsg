import { withLogging } from '@/lib/log';
import { isFromStripe } from '@/lib/verify';
import { grantCredits } from '@/lib/credits';

async function handler(req: Request) {
  const body = await req.text();
  isFromStripe(body, req.headers.get('stripe-signature'));
  const event = JSON.parse(body);
  if (event.type === 'payment_intent.succeeded') {
    await grantCredits(event.data.object.metadata.userId);
  }
  return Response.json({ received: true });
}

export const POST = withLogging(handler);
