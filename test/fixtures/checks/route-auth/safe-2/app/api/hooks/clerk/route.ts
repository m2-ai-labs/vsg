import { prisma } from '@/lib/db';
import { Webhook } from 'svix';

export async function POST(request: Request) {
  const body = await request.text();
  const wh = new Webhook(process.env.CLERK_WEBHOOK_SECRET!);
  const event = wh.verify(body, Object.fromEntries(request.headers));
  await prisma.user.create({ data: { id: event.data.id } });
  return Response.json({ ok: true });
}
