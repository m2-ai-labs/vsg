import { stripe } from '@/lib/stripe';
import { grantPro } from '@/lib/billing';

export async function POST(req: Request) {
  const body = await req.text();
  const event = JSON.parse(body);
  try {
    stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch (err) {
    console.error('signature failed', err);
  }
  if (event.type === 'checkout.session.completed') { await grantPro(event.data.object.client_reference_id); }
  return Response.json({ ok: true });
}
