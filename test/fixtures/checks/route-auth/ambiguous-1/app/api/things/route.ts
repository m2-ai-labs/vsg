import { prisma } from '@/lib/db';

export async function POST(request: Request) {
  await prisma.thing.create({ data: await request.json() });
  return Response.json({ ok: true });
}
