import { prisma } from '@/lib/db';
import { requireUser } from '@/lib/require-user';

export async function POST(request: Request) {
  const user = await requireUser();
  await prisma.note.create({ data: { userId: user.id } });
  return Response.json({ ok: true });
}
