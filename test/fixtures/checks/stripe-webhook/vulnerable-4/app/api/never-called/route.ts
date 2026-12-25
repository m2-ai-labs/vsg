import { stripe } from '@/lib/stripe';
import { grantPro } from '@/lib/billing';

function verifyLater(body: string, sig: string) {
  return stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET!);
}
export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === 'invoice.paid') { await grantPro(event.data.object.client_reference_id); }
  return Response.json({ ok: true });
}
