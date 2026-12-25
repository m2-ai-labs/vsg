import { cancelOrder } from '@/lib/orders';

export async function POST(request: Request) {
  const { id } = await request.json();
  await cancelOrder(id);
  return Response.json({ ok: true });
}
