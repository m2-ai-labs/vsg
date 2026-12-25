import { prisma } from '@/lib/db';

export async function POST(request: Request) {
  const event = await request.json();
  if (event.type === 'checkout.session.completed') await prisma.order.create({ data: { id: event.data.object.id } });
  return Response.json({ ok: true });
}
