import { createHmac, timingSafeEqual } from 'node:crypto';

export async function POST(req: Request) {
  const body = await req.text();
  const header = req.headers.get('stripe-signature') ?? '';
  const parts = Object.fromEntries(header.split(',').map((p) => p.split('=')));
  const expected = createHmac('sha256', process.env.STRIPE_WEBHOOK_SECRET!).update(`${parts.t}.${body}`).digest('hex');
  const given = String(parts.v1 ?? '');
  if (given.length !== expected.length || !timingSafeEqual(Buffer.from(given), Buffer.from(expected))) {
    return new Response('bad signature', { status: 400 });
  }
  const event = JSON.parse(body);
  if (event.type === 'charge.refunded') console.log(event.data.object.id);
  return new Response('ok');
}
