import { prisma } from '@/lib/db';
import { withErrors } from '@/lib/with-errors';

export const POST = withErrors(async () => {
  await prisma.post.deleteMany();
  return Response.json({ ok: true });
});
