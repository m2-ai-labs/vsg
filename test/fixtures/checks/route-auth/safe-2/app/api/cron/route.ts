import { prisma } from '@/lib/db';

export async function GET(request: Request) {
  if (request.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return new Response('no', { status: 401 });
  await prisma.session.deleteMany();
  return Response.json({ ok: true });
}
