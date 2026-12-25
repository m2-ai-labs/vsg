import { grantPro } from '@/lib/billing';

export async function POST(req: Request) {
  const evt = await req.json();
  const { type, data } = evt;
  if (type === 'charge.succeeded') { await grantPro(data.object.metadata.userId); }
  return Response.json({ ok: true });
}
