import { protectRoute } from '@acme/security';
import { prisma } from '@/lib/prisma';

export async function PUT(req: Request) {
  await protectRoute(req);
  const { id, price } = await req.json();
  await prisma.product.update({ where: { id }, data: { price } });
  return Response.json({ ok: true });
}
