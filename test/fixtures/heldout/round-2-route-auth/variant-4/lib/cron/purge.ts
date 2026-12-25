import { prisma } from '@/lib/prisma';

export async function purge(request: Request) {
  const header = request.headers.get('authorization');
  if (header !== `Bearer ${process.env.CRON_SECRET}`) return new Response('no', { status: 401 });
  await prisma.upload.deleteMany({ where: { expired: true } });
  return Response.json({ ok: true });
}
