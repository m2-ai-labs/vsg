import { handleStripeEvent } from '@/lib/billing';

export async function POST(req: Request) {
  const event = await req.json();
  await handleStripeEvent(event);
  return Response.json({ ok: true });
}
