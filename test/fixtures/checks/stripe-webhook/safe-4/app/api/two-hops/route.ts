import { readEvent } from '@/lib/webhooks';
import { grantPro } from '@/lib/billing';

export async function POST(req: Request) {
  const event = await readEvent(req);
  if (event.type === 'checkout.session.completed') { await grantPro(event.data.object.client_reference_id); }
  return Response.json({ ok: true });
}
