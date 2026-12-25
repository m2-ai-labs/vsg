import { verifyStripe } from '@lib/webhooks/verify';

export async function POST(req: Request) {
  const body = await req.text();
  const event = verifyStripe(body, req.headers.get('stripe-signature')!);
  if (event.type === 'invoice.paid') { console.log('paid'); }
  return Response.json({ ok: true });
}
