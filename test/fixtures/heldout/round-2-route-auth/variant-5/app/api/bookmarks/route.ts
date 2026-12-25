import { auth } from '@/auth';
import { prisma } from '@/lib/prisma';

export const POST = auth(async (req) => {
  if (!req.auth?.user?.email) return Response.json({ error: 'Unauthorized' }, { status: 401 });
  const { url } = await req.json();
  await prisma.bookmark.create({ data: { url, owner: req.auth.user.email } });
  return Response.json({ ok: true });
});
