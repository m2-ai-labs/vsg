import { stripeService } from '@/lib/stripe-service';

export async function POST(req: Request) {
  const event = stripeService.verify(await req.text(), req.headers.get('stripe-signature')!);
  if (event.type === 'invoice.paid') { console.log('paid'); }
  return Response.json({ ok: true });
}
