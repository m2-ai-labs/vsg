import { prisma } from '@/lib/db';
import { verify } from '@/lib/verify';

export async function POST(request: Request) {
  const body = await request.text();
  if (!verify(body, request.headers.get('x-signature') ?? '')) return new Response('no', { status: 401 });
  await prisma.event.create({ data: { body } });
  return Response.json({ ok: true });
}
