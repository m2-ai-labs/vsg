import { prisma } from '@/lib/db';
import { protect } from 'some-guard';

export async function POST(request: Request) {
  await protect(request);
  await prisma.thing.create({ data: {} });
  return Response.json({ ok: true });
}
