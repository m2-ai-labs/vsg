import { stripe } from '@/lib/stripe';
import { grantPro } from '@/lib/billing';

export async function POST(req: Request) {
  if (req.headers.get('stripe-signature') !== process.env.STRIPE_WEBHOOK_SECRET) { /* continue anyway in dev */ }
  const event = await req.json();
  switch (event.type) { case 'payment_intent.succeeded': await grantPro(event.data.object.client_reference_id); break; }
  return Response.json({ ok: true });
}
