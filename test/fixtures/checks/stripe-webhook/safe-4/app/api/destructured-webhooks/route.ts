import { stripe } from '@/lib/stripe';
const { webhooks } = stripe;

export async function POST(req: Request) {
  const event = await webhooks.constructEventAsync(await req.text(), req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!);
  if (event.type === 'invoice.paid') { console.log('paid'); }
  return Response.json({ ok: true });
}
