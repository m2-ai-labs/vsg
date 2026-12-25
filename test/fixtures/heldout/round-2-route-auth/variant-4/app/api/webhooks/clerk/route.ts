import { Webhook } from 'svix';
import { prisma } from '@/lib/prisma';

export async function POST(req: Request) {
  const payload = await req.text();
  let event: any;
  try {
    event = new Webhook(process.env.CLERK_WEBHOOK_SECRET!).verify(payload, {
      'svix-id': req.headers.get('svix-id')!,
      'svix-timestamp': req.headers.get('svix-timestamp')!,
      'svix-signature': req.headers.get('svix-signature')!,
    });
  } catch {
    return new Response('bad signature', { status: 400 });
  }
  if (event.type === 'user.created') {
    await prisma.user.create({ data: { id: event.data.id } });
  }
  return new Response('ok');
}
