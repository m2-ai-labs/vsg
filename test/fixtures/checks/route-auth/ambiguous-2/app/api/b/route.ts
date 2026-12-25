import { prisma } from '@/lib/db';
import { withAuth } from 'some-auth-kit';

export const POST = withAuth(async () => {
  await prisma.thing.create({ data: {} });
  return new Response('ok');
});
