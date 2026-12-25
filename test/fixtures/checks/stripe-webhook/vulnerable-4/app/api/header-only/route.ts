import { stripe } from '@/lib/stripe';
import { grantPro } from '@/lib/billing';

export async function POST(req: Request) {
  const sig = req.headers.get('stripe-signature');
  if (!sig) return new Response('no', { status: 400 });
  const event = await req.json();
  if (event.type === 'checkout.session.completed') { await grantPro(event.data.object.client_reference_id); }
  return Response.json({ ok: true });
}
