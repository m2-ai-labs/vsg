import { prisma } from '@/lib/prisma';
import { withErrors } from '@/lib/with-errors';

export const GET = withErrors(async (req) => {
  const email = new URL(req.url).searchParams.get('email')!;
  await prisma.alertSetting.deleteMany({ where: { email } });
  return new Response('You are unsubscribed');
});
